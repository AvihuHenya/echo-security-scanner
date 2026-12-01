import type { ErrorRequestHandler } from "express";
import { z } from "zod";
import { ApiError } from "./errors.js";

// Express reports problems with the request itself, such as a bad URL encoding, with a status.
const clientErrorStatus = (error: unknown): number | undefined => {
  if (typeof error !== "object" || error === null || !("status" in error)) return undefined;
  const { status } = error;
  return typeof status === "number" && status >= 400 && status < 500 ? status : undefined;
};

export const errorHandler: ErrorRequestHandler = (error, _request, response, next) => {
  if (response.headersSent) {
    next(error);
    return;
  }
  if (error instanceof ApiError) {
    response.status(error.status).json({ error: error.message });
    return;
  }
  if (error instanceof z.ZodError) {
    response.status(400).json({ error: error.issues[0]?.message ?? "Invalid request" });
    return;
  }
  const status = clientErrorStatus(error);
  if (status !== undefined) {
    response.status(status).json({ error: error instanceof Error ? error.message : "Bad request" });
    return;
  }
  console.error("Unhandled request error:", error);
  response.status(500).json({ error: "Internal server error" });
};
