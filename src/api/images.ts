import { Router } from "express";
import type { Queries } from "../db/queries.js";
import { ApiError } from "./errors.js";
import { imagePath, severityQuery } from "./validation.js";

export const imagesRouter = (queries: Queries): Router => {
  const router = Router();

  router.get("/images", async (_request, response) => {
    response.json({ images: await queries.listImages() });
  });

  router.get("/images/:image_name/:tag/cves", async (request, response) => {
    const { image_name, tag } = imagePath.parse(request.params);
    const { severity } = severityQuery.parse(request.query);
    const result = await queries.getImageCves(image_name, tag, severity);
    if (!result) throw new ApiError(404, `Image "${image_name}:${tag}" not found`);
    response.json(result);
  });

  return router;
};
