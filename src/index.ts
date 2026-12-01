import { z } from "zod";
import { createApp } from "./api/app.js";
import { runMigrations } from "./db/migrate.js";
import { pingDatabase } from "./db/ping.js";
import { createPool } from "./db/pool.js";
import { createQueries } from "./db/queries.js";
import { insertImages, saveScanFailure, saveScanSuccess } from "./db/scan-results.js";
import { runCycle, type CycleDependencies } from "./scanner/cycle.js";
import { IMAGES } from "./scanner/images.js";
import { startScheduler } from "./scanner/scheduler.js";
import { createTrivy } from "./scanner/trivy.js";

const env = z
  .object({
    DATABASE_URL: z.url(),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
    SCAN_INTERVAL_SECONDS: z.coerce.number().int().min(1).max(86_400).default(900),
    SCAN_TIMEOUT_SECONDS: z.coerce.number().int().min(1).max(3600).default(300),
  })
  .parse(process.env);

const pool = createPool(env.DATABASE_URL);
const applied = await runMigrations(pool);
console.log(`Migrations applied: ${applied.join(", ") || "none"}`);
await insertImages(pool, IMAGES);

const app = createApp({
  checkHealth: () => pingDatabase(pool),
  queries: createQueries(pool),
});
const server = app.listen(env.PORT, (error) => {
  if (error) throw error;
  console.log(`Listening on port ${env.PORT}`);
});

const dependencies: CycleDependencies = {
  images: IMAGES,
  trivy: createTrivy({ scanTimeoutMs: env.SCAN_TIMEOUT_SECONDS * 1000 }),
  saveSuccess: (image, report) => saveScanSuccess(pool, image, report),
  saveFailure: (image, message) => saveScanFailure(pool, image, message),
};
const scheduler = startScheduler(
  (signal) => runCycle(dependencies, signal),
  env.SCAN_INTERVAL_SECONDS * 1000,
);

const closeServer = (): Promise<void> =>
  new Promise((resolve) => {
    server.close(() => resolve());
  });

const shutdown = async (signal: NodeJS.Signals): Promise<void> => {
  console.log(`${signal} received, shutting down`);
  // Exit before Docker's 10 second kill deadline if something will not finish.
  setTimeout(() => process.exit(1), 8000).unref();
  try {
    await Promise.all([scheduler.stop(), closeServer()]);
    await pool.end();
    process.exit(0);
  } catch (error) {
    console.error("Shutdown failed:", error);
    process.exit(1);
  }
};

process.once("SIGTERM", shutdown);
process.once("SIGINT", shutdown);
