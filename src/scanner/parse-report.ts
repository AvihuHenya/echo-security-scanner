import { z } from "zod";

// Ordered from lowest to highest: the position is the rank.
const SEVERITIES = ["UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"] as const;

export type Severity = (typeof SEVERITIES)[number];

export interface Cve {
  id: string;
  title: string | null;
  description: string | null;
}

export interface Finding {
  cveId: string;
  packageName: string;
  installedVersion: string;
  packageType: string;
  fixedVersion: string | null;
  severity: Severity;
}

export interface ParsedReport {
  cves: Cve[];
  findings: Finding[];
}

const vulnerabilitySchema = z.object({
  VulnerabilityID: z.string().min(1),
  PkgName: z.string().min(1),
  InstalledVersion: z.string().nullish(),
  FixedVersion: z.string().nullish(),
  Severity: z.enum(SEVERITIES).catch("UNKNOWN"),
  Title: z.string().nullish(),
  Description: z.string().nullish(),
});

const reportSchema = z.object({
  // Another report format could look like "no findings" and wipe stored ones.
  SchemaVersion: z.literal(2),
  ArtifactName: z.string().min(1),
  Results: z
    .array(
      z.object({
        Type: z.string().nullish(),
        Vulnerabilities: z.array(vulnerabilitySchema).nullish(),
      }),
    )
    .nullish(),
});

const outranks = (candidate: Finding, current: Finding): boolean => {
  const difference =
    SEVERITIES.indexOf(candidate.severity) - SEVERITIES.indexOf(current.severity);
  if (difference !== 0) return difference > 0;
  return candidate.fixedVersion !== null && current.fixedVersion === null;
};

export const parseTrivyReport = (input: unknown): ParsedReport => {
  const report = reportSchema.parse(input);
  const cves = new Map<string, Cve>();
  const findings = new Map<string, Finding>();

  for (const result of report.Results ?? []) {
    for (const vulnerability of result.Vulnerabilities ?? []) {
      const id = vulnerability.VulnerabilityID;
      const known = cves.get(id);
      cves.set(id, {
        id,
        title: known?.title ?? (vulnerability.Title || null),
        description: known?.description ?? (vulnerability.Description || null),
      });

      const finding: Finding = {
        cveId: id,
        packageName: vulnerability.PkgName,
        installedVersion: vulnerability.InstalledVersion ?? "",
        packageType: result.Type ?? "",
        fixedVersion: vulnerability.FixedVersion || null,
        severity: vulnerability.Severity,
      };
      const key = JSON.stringify([
        finding.cveId,
        finding.packageName,
        finding.installedVersion,
        finding.packageType,
      ]);
      const current = findings.get(key);
      if (!current || outranks(finding, current)) findings.set(key, finding);
    }
  }

  return { cves: [...cves.values()], findings: [...findings.values()] };
};
