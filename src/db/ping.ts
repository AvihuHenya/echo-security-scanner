import type pg from "pg";

export const pingDatabase = async (pool: pg.Pool): Promise<void> => {
  // The timeout keeps the health check from hanging on an unresponsive server.
  const query = { text: "SELECT 1", query_timeout: 3000 };
  await pool.query(query);
};
