import { z } from "zod";
import type { ImageRef } from "./images.js";
import { parseTrivyReport, type ParsedReport } from "./parse-report.js";
import type { Trivy } from "./trivy.js";

export interface CycleDependencies {
  images: readonly ImageRef[];
  trivy: Trivy;
  saveSuccess: (image: ImageRef, report: ParsedReport) => Promise<void>;
  saveFailure: (image: ImageRef, message: string) => Promise<void>;
}

const describeError = (error: unknown): string => {
  if (error instanceof z.ZodError) return `Invalid Trivy report: ${z.prettifyError(error)}`;
  return error instanceof Error ? error.message : String(error);
};

export const runCycle = async (
  { images, trivy, saveSuccess, saveFailure }: CycleDependencies,
  signal: AbortSignal,
): Promise<void> => {
  const recordFailure = async (image: ImageRef, message: string): Promise<void> => {
    console.error(`${image.name}:${image.tag} failed: ${message}`);
    try {
      await saveFailure(image, message);
    } catch (error) {
      console.error(`Could not record the failure: ${describeError(error)}`);
    }
  };

  console.log("Scan cycle started");

  try {
    await trivy.updateDatabase(signal);
  } catch (error) {
    if (signal.aborted) return;
    const reason = describeError(error);
    console.warn(`Vulnerability database update failed: ${reason}`);
    const usable = await trivy.hasDatabase(signal).catch(() => false);
    if (signal.aborted) return;
    if (!usable) {
      for (const image of images) {
        await recordFailure(image, `Vulnerability database unavailable: ${reason}`);
      }
      return;
    }
    console.warn("Scanning with the existing vulnerability database");
  }

  for (const image of images) {
    if (signal.aborted) return;
    const reference = `${image.name}:${image.tag}`;
    const startedAt = Date.now();
    try {
      const report = parseTrivyReport(await trivy.scanImage(reference, signal));
      // An interrupted scan is not a failed one, so nothing is recorded.
      if (signal.aborted) return;
      await saveSuccess(image, report);
      const seconds = ((Date.now() - startedAt) / 1000).toFixed(1);
      console.log(`${reference} scanned in ${seconds}s: ${report.findings.length} findings`);
    } catch (error) {
      if (signal.aborted) return;
      await recordFailure(image, describeError(error));
    }
  }
};
