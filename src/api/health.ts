import { Router } from "express";

export const healthRouter = (checkHealth: () => Promise<void>): Router => {
  const router = Router();
  router.get("/health", async (_request, response) => {
    try {
      await checkHealth();
      response.json({ status: "ok" });
    } catch (error) {
      console.error("Health check failed:", error);
      response.status(503).json({ status: "error" });
    }
  });
  return router;
};
