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
