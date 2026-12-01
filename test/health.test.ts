import { once } from "node:events";
import { describe, expect, it } from "vitest";
import { createApp } from "../src/api/app.js";
import { pingDatabase } from "../src/db/ping.js";
import { createPool } from "../src/db/pool.js";
import { createQueries } from "../src/db/queries.js";
import { TEST_DATABASE_URL } from "./database-url.js";

const getHealth = async (databaseUrl: string): Promise<{ status: number; body: unknown }> => {
  const pool = createPool(databaseUrl);
  const server = createApp({
    checkHealth: () => pingDatabase(pool),
    queries: createQueries(pool),
  }).listen(0);
  try {
    await once(server, "listening");
    const address = server.address();
    if (address === null || typeof address === "string") throw new Error("No server port");
    const response = await fetch(`http://127.0.0.1:${address.port}/health`);
    return { status: response.status, body: await response.json() };
  } finally {
    server.close();
    await pool.end();
  }
};

describe("GET /health", () => {
  it("returns 200 when the database answers", async () => {
    expect(await getHealth(TEST_DATABASE_URL)).toEqual({ status: 200, body: { status: "ok" } });
  });

  it("returns 503 when the database is unreachable", async () => {
    // Nothing listens on port 1.
    const url = "postgres://scanner:scanner@127.0.0.1:1/scanner_test";
    expect(await getHealth(url)).toEqual({ status: 503, body: { status: "error" } });
  });
});
