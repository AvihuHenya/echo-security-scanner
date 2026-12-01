import express, { type Express } from "express";
import type { Queries } from "../db/queries.js";
import { cvesRouter } from "./cves.js";
import { errorHandler } from "./error-handler.js";
import { healthRouter } from "./health.js";
import { imagesRouter } from "./images.js";

export interface AppDependencies {
  checkHealth: () => Promise<void>;
  queries: Queries;
}

export const createApp = ({ checkHealth, queries }: AppDependencies): Express => {
  const app = express();
  app.disable("x-powered-by");
  app.use(healthRouter(checkHealth));
  app.use("/api", imagesRouter(queries), cvesRouter(queries));
  app.use((_request, response) => {
    response.status(404).json({ error: "Not found" });
  });
  app.use(errorHandler);
  return app;
};
