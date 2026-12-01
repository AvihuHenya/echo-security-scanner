import pg from "pg";

export const createPool = (connectionString: string): pg.Pool => {
  const pool = new pg.Pool({ connectionString, connectionTimeoutMillis: 3000 });
  // Without a listener, an idle connection dropping (e.g. Postgres restart) crashes the process.
  pool.on("error", (error) => {
    console.error("Idle database connection failed:", error.message);
  });
  return pool;
};
