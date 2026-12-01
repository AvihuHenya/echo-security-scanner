import { z } from "zod";
import { SEVERITIES } from "../shared/severity.js";

export const severityQuery = z.object({
  severity: z
    .string({ error: "severity must be given once" })
    .transform((value) => value.toUpperCase())
    .pipe(
      z.enum(SEVERITIES, {
        error: (issue) =>
          `Unknown severity ${JSON.stringify(issue.input)}. Allowed: ${SEVERITIES.join(", ")}`,
      }),
    )
    .optional(),
});

// A NUL character makes PostgreSQL fail, which would surface as a 500.
const pathText = (label: string) =>
  z
    .string()
    .max(256, `Invalid ${label}`)
    .refine((value) => !value.includes("\0"), `Invalid ${label}`);

export const imagePath = z.object({
  image_name: pathText("image name"),
  tag: pathText("tag"),
});

export const cvePath = z.object({ cve_id: pathText("CVE ID") });
