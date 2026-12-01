import { existsSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { z } from "zod";
import { createTrivy } from "../../src/scanner/trivy.js";

const fake = fileURLToPath(new URL("../fixtures/fake-trivy.mjs", import.meta.url));
const command = [process.execPath, fake] as const;
const trivy = createTrivy({ command, scanTimeoutMs: 10_000 });
const signal = new AbortController().signal;

describe("createTrivy", () => {
  it("passes the agreed flags and removes the temporary directory", async () => {
    const output = z
      .object({ args: z.array(z.string()), temporaryDirectory: z.string() })
      .parse(await trivy.scanImage("alpine:3.12", signal));

    expect(output.args.join(" ")).toContain(
      "--scanners vuln --image-src remote --skip-db-update --no-progress --skip-version-check --disable-telemetry --skip-files usr/share/java/libintl.jar --timeout 70s alpine:3.12",
    );
    expect(existsSync(output.temporaryDirectory)).toBe(false);
  });

  it("reports Trivy's error output", async () => {
    await expect(trivy.scanImage("missing:1", signal)).rejects.toThrow(
      "Trivy failed (1): FATAL image not found",
    );
  });

  it("kills a scan that exceeds the timeout", async () => {
    const impatient = createTrivy({ command, scanTimeoutMs: 500 });
    await expect(impatient.scanImage("hang:1", signal)).rejects.toThrow("timed out after 0.5s");
  });

  it("kills a running scan on abort", async () => {
    const controller = new AbortController();
    const scan = trivy.scanImage("hang:1", controller.signal);
    setTimeout(() => controller.abort(), 200);
    await expect(scan).rejects.toThrow("aborted");
  });

  it("rejects output that is not JSON", async () => {
    await expect(trivy.scanImage("garbage:1", signal)).rejects.toThrow(SyntaxError);
  });

  it("fails clearly when the binary is missing", async () => {
    const absent = createTrivy({ command: ["no-such-trivy-binary"], scanTimeoutMs: 1000 });
    await expect(absent.scanImage("alpine:3.12", signal)).rejects.toThrow("ENOENT");
  });

  it("detects an existing database", async () => {
    expect(await trivy.hasDatabase(signal)).toBe(true);
  });
});
