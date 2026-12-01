import { Router } from "express";
import type { Queries } from "../db/queries.js";
import { ApiError } from "./errors.js";
import { cvePath, severityQuery } from "./validation.js";

export const cvesRouter = (queries: Queries): Router => {
  const router = Router();

  router.get("/cves", async (request, response) => {
    const { severity } = severityQuery.parse(request.query);
    response.json({ cves: await queries.listCves(severity) });
  });

  router.get("/cves/:cve_id/images", async (request, response) => {
    const { cve_id } = cvePath.parse(request.params);
    const result = await queries.getCveImages(cve_id);
    if (!result) throw new ApiError(404, `CVE "${cve_id}" not found`);
    response.json(result);
  });

  return router;
};
