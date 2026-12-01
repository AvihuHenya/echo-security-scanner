import { execFile } from "node:child_process";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { z } from "zod";

export interface Trivy {
  updateDatabase: (signal: AbortSignal) => Promise<void>;
  hasDatabase: (signal: AbortSignal) => Promise<boolean>;
  /** Resolves with the parsed but unvalidated JSON report. */
  scanImage: (image: string, signal: AbortSignal) => Promise<unknown>;
}

export interface TrivyOptions {
  scanTimeoutMs: number;
  databaseTimeoutMs?: number;
  /** Executable followed by any leading arguments. */
  command?: readonly [string, ...string[]];
}

// Trivy downloads a 1.5 GB Java database just to look at this file, and finds nothing in it.
const SKIPPED_JAR = "usr/share/java/libintl.jar";

const QUIET_FLAGS = ["--skip-version-check", "--disable-telemetry"];

const versionSchema = z.object({ VulnerabilityDB: z.object({}).optional() });

export const createTrivy = ({
  scanTimeoutMs,
  databaseTimeoutMs = 600_000,
  command = ["trivy"],
}: TrivyOptions): Trivy => {
  const [executable, ...leadingArgs] = command;

  const run = async (
    args: string[],
    timeoutMs: number,
    signal: AbortSignal,
    env: NodeJS.ProcessEnv = process.env,
  ): Promise<string> => {
    signal.throwIfAborted();
    let kill = (): void => {};
    try {
      return await new Promise<string>((resolve, reject) => {
        const child = execFile(
          executable,
          [...leadingArgs, ...args],
          { env, timeout: timeoutMs, killSignal: "SIGKILL", maxBuffer: 10 * 1024 * 1024 },
          (error, stdout, stderr) => {
            if (signal.aborted) reject(new Error("Trivy was aborted"));
            else if (!error) resolve(stdout);
            else if (error.killed) {
              reject(new Error(`Trivy timed out after ${timeoutMs / 1000}s`));
            } else {
              // The fatal message is at the end of Trivy's log.
              const detail = stderr.trim().slice(-1500) || error.message;
              reject(new Error(`Trivy failed (${error.code ?? "no exit code"}): ${detail}`));
            }
          },
        );
        // Killing here, not through execFile's `signal`, settles only after the process has exited.
        kill = () => child.kill("SIGKILL");
        signal.addEventListener("abort", kill, { once: true });
      });
    } finally {
      signal.removeEventListener("abort", kill);
    }
  };

  return {
    updateDatabase: async (signal) => {
      const args = ["image", "--download-db-only", "--no-progress", ...QUIET_FLAGS];
      await run(args, databaseTimeoutMs, signal);
    },

    hasDatabase: async (signal) => {
      const output = await run(["version", "--format", "json"], 30_000, signal);
      return versionSchema.parse(JSON.parse(output)).VulnerabilityDB !== undefined;
    },

    scanImage: async (image, signal) => {
      // Holds the report and Trivy's own temporary files, which a killed process leaves behind.
      const directory = await mkdtemp(join(tmpdir(), "scan-"));
      try {
        const reportPath = join(directory, "report.json");
        const args = [
          "image",
          ...["--format", "json", "--output", reportPath],
          ...["--scanners", "vuln", "--image-src", "remote"],
          ...["--skip-db-update", "--no-progress", ...QUIET_FLAGS],
          ...["--skip-files", SKIPPED_JAR],
          // Longer than our own limit, so that ours is the one that applies.
          ...["--timeout", `${Math.ceil(scanTimeoutMs / 1000) + 60}s`],
          image,
        ];
        await run(args, scanTimeoutMs, signal, { ...process.env, TMPDIR: directory });
        return JSON.parse(await readFile(reportPath, "utf8"));
      } finally {
        await rm(directory, { recursive: true, force: true, maxRetries: 3 });
      }
    },
  };
};
