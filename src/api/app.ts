import express, { type Express } from "express";
import { errorHandler } from "./error-handler.js";
import { healthRouter } from "./health.js";

export interface AppDependencies {
  checkHealth: () => Promise<void>;
}

export const createApp = ({ checkHealth }: AppDependencies): Express => {
  const app = express();
  app.disable("x-powered-by");
  app.use(healthRouter(checkHealth));
  app.use(errorHandler);
  return app;
};
