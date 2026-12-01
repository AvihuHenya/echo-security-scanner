import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { afterAll, beforeEach, describe, expect, it } from "vitest";
import { runMigrations } from "../src/db/migrate.js";
import { createPool } from "../src/db/pool.js";
import { TEST_DATABASE_URL } from "./database-url.js";

const pool = createPool(TEST_DATABASE_URL);

const tableNames = async (): Promise<string[]> => {
  const { rows } = await pool.query<{ tablename: string }>(
    "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename",
  );
  return rows.map((row) => row.tablename);
};

beforeEach(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
});

afterAll(async () => {
  await pool.end();
});

describe("runMigrations", () => {
  it("creates the schema once and is harmless to run again", async () => {
    expect(await runMigrations(pool)).toEqual(["001_init.sql"]);
    expect(await runMigrations(pool)).toEqual([]);
    expect(await tableNames()).toEqual(["cves", "image_cves", "images", "schema_migrations"]);
  });

  it("applies each file once when two runs overlap", async () => {
    const results = await Promise.all([runMigrations(pool), runMigrations(pool)]);
    expect(results.flat()).toEqual(["001_init.sql"]);
  });

  it("rolls back a failing file without recording it, and releases the lock", async () => {
    const directory = await mkdtemp(join(tmpdir(), "migrations-"));
    try {
      await writeFile(join(directory, "001_ok.sql"), "CREATE TABLE kept (id integer);");
      await writeFile(
        join(directory, "002_bad.sql"),
        "CREATE TABLE discarded (id integer); SELECT * FROM missing_table;",
      );
      const url = pathToFileURL(`${directory}/`);

      await expect(runMigrations(pool, url)).rejects.toThrow("missing_table");
      expect(await tableNames()).toEqual(["kept", "schema_migrations"]);
      const { rows } = await pool.query("SELECT name FROM schema_migrations");
      expect(rows).toEqual([{ name: "001_ok.sql" }]);

      await writeFile(join(directory, "002_bad.sql"), "CREATE TABLE fixed (id integer);");
      expect(await runMigrations(pool, url)).toEqual(["002_bad.sql"]);
    } finally {
      await rm(directory, { recursive: true, force: true });
    }
  });
});
