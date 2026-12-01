import { readdir, readFile } from "node:fs/promises";
import type pg from "pg";

const DEFAULT_DIRECTORY = new URL("./migrations/", import.meta.url);
const LOCK_KEY = 727_001;

export const runMigrations = async (
  pool: pg.Pool,
  directory: URL = DEFAULT_DIRECTORY,
): Promise<string[]> => {
  const files = (await readdir(directory)).filter((file) => file.endsWith(".sql")).sort();
  const client = await pool.connect();
  try {
    await client.query("SELECT pg_advisory_lock($1)", [LOCK_KEY]);
    await client.query(`
      CREATE TABLE IF NOT EXISTS schema_migrations (
        name       text PRIMARY KEY,
        applied_at timestamptz NOT NULL DEFAULT now()
      )`);
    const { rows } = await client.query<{ name: string }>("SELECT name FROM schema_migrations");
    const applied = new Set(rows.map((row) => row.name));
    const pending = files.filter((file) => !applied.has(file));

    for (const file of pending) {
      const sql = await readFile(new URL(file, directory), "utf8");
      await client.query("BEGIN");
      await client.query(sql);
      await client.query("INSERT INTO schema_migrations (name) VALUES ($1)", [file]);
      await client.query("COMMIT");
    }
    return pending;
  } finally {
    // Destroying the connection releases the advisory lock and rolls back any open transaction.
    client.release(true);
  }
};
