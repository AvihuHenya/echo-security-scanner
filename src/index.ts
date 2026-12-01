import { z } from "zod";
import { createApp } from "./api/app.js";
import { runMigrations } from "./db/migrate.js";
import { pingDatabase } from "./db/ping.js";
import { createPool } from "./db/pool.js";

const env = z
  .object({
    DATABASE_URL: z.url(),
    PORT: z.coerce.number().int().min(1).max(65535).default(3000),
  })
  .parse(process.env);

const pool = createPool(env.DATABASE_URL);
const applied = await runMigrations(pool);
console.log(`Migrations applied: ${applied.join(", ") || "none"}`);

const app = createApp({ checkHealth: () => pingDatabase(pool) });
const server = app.listen(env.PORT, (error) => {
  if (error) throw error;
  console.log(`Listening on port ${env.PORT}`);
});

const shutdown = (signal: NodeJS.Signals): void => {
  console.log(`${signal} received, shutting down`);
  // Exit before Docker's 10 second kill deadline if a connection will not drain.
  setTimeout(() => process.exit(1), 8000).unref();
  server.close(() => {
    pool.end().then(
      () => process.exit(0),
      (error: unknown) => {
        console.error("Failed to close the database pool:", error);
        process.exit(1);
      },
    );
  });
};

process.once("SIGTERM", shutdown);
process.once("SIGINT", shutdown);
