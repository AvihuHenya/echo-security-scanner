import type pg from "pg";

export const pingDatabase = async (pool: pg.Pool): Promise<void> => {
  await pool.query("SELECT 1");
};
