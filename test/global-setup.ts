import pg from "pg";
import { TEST_DATABASE_URL } from "./database-url.js";

const setup = async (): Promise<void> => {
  const url = new URL(TEST_DATABASE_URL);
  const database = url.pathname.slice(1);
  // Tests drop the schema, so refuse to run against anything but a test database.
  if (!/^[a-z0-9_]+_test$/.test(database)) {
    throw new Error(`Test database name must end in "_test", got "${database}"`);
  }
  url.pathname = "/postgres";
  const client = new pg.Client({ connectionString: url.toString() });
  await client.connect();
  try {
    const { rowCount } = await client.query("SELECT 1 FROM pg_database WHERE datname = $1", [
      database,
    ]);
    if (rowCount === 0) await client.query(`CREATE DATABASE ${database}`);
  } finally {
    await client.end();
  }
};

export default setup;
