import type pg from "pg";
import { SEVERITIES, type Severity } from "../shared/severity.js";

export interface ScanInfo {
  name: string;
  tag: string;
  scan_status: "pending" | "success" | "failed";
  last_scanned_at: Date | null;
  last_success_at: Date | null;
  last_error: string | null;
}

export interface CveCounts {
  CRITICAL: number;
  HIGH: number;
  MEDIUM: number;
  LOW: number;
  UNKNOWN: number;
  total: number;
}

export interface PackageFinding {
  name: string;
  version: string;
  type: string;
  fixed_version: string | null;
  severity: Severity;
}

export interface ImageSummary extends ScanInfo {
  cve_counts: CveCounts;
}

export interface ImageCves {
  image: ScanInfo;
  cves: { id: string; title: string | null; severity: Severity; packages: PackageFinding[] }[];
}

export interface CveSummary {
  id: string;
  title: string | null;
  severity: Severity;
}

export interface CveImages {
  cve: { id: string; title: string | null; description: string | null };
  images: {
    name: string;
    tag: string;
    severity: Severity;
    scan_status: ScanInfo["scan_status"];
    last_success_at: Date | null;
    packages: PackageFinding[];
  }[];
}

// Rank is the 1-based position in SEVERITIES, so higher means worse. A CVE counts once per image
// (or once overall) at its highest rank. Sorting uses the "C" collation so order never depends on
// the database's locale.
const rank = (column: string): string => `array_position($1::text[], ${column})`;

interface PackageColumns {
  package_name: string;
  installed_version: string;
  package_type: string;
  fixed_version: string | null;
  severity: Severity;
}

const toPackage = (row: PackageColumns): PackageFinding => ({
  name: row.package_name,
  version: row.installed_version,
  type: row.package_type,
  fixed_version: row.fixed_version,
  severity: row.severity,
});

export const createQueries = (pool: pg.Pool) => ({
  listImages: async (): Promise<ImageSummary[]> => {
    const { rows } = await pool.query<
      ScanInfo & { id: number; severity: Severity | null; cves: number }
    >(
      `WITH per_cve AS (
         SELECT image_id, cve_id, max(${rank("severity")}) AS rank
         FROM image_cves GROUP BY image_id, cve_id
       )
       SELECT i.id, i.name, i.tag, i.scan_status, i.last_scanned_at, i.last_success_at,
              i.last_error, ($1::text[])[p.rank] AS severity, count(p.cve_id)::int AS cves
       FROM images i LEFT JOIN per_cve p ON p.image_id = i.id
       GROUP BY i.id, p.rank
       ORDER BY i.id`,
      [SEVERITIES],
    );

    const images = new Map<number, ImageSummary>();
    for (const row of rows) {
      let image = images.get(row.id);
      if (!image) {
        const { name, tag, scan_status, last_scanned_at, last_success_at, last_error } = row;
        const cve_counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0, total: 0 };
        image = { name, tag, scan_status, last_scanned_at, last_success_at, last_error, cve_counts };
        images.set(row.id, image);
      }
      if (row.severity !== null) image.cve_counts[row.severity] = row.cves;
      image.cve_counts.total += row.cves;
    }
    return [...images.values()];
  },

  /** Resolves to undefined when the image is not one of the scanned images. */
  getImageCves: async (
    name: string,
    tag: string,
    severity: Severity | undefined,
  ): Promise<ImageCves | undefined> => {
    const { rows: images } = await pool.query<ScanInfo & { id: number }>(
      `SELECT id, name, tag, scan_status, last_scanned_at, last_success_at, last_error
       FROM images WHERE name = $1 AND tag = $2`,
      [name, tag],
    );
    const found = images[0];
    if (!found) return undefined;
    const { id, ...image } = found;

    const { rows } = await pool.query<
      PackageColumns & { cve_id: string; title: string | null; cve_severity: Severity }
    >(
      `WITH findings AS (
         SELECT ic.*, c.title, max(${rank("ic.severity")}) OVER (PARTITION BY ic.cve_id) AS cve_rank
         FROM image_cves ic JOIN cves c ON c.id = ic.cve_id
         WHERE ic.image_id = $2
       )
       SELECT cve_id, title, ($1::text[])[cve_rank] AS cve_severity, package_name,
              installed_version, package_type, fixed_version, severity
       FROM findings
       WHERE $3::text IS NULL OR ($1::text[])[cve_rank] = $3
       ORDER BY cve_rank DESC, cve_id COLLATE "C", package_name COLLATE "C",
                installed_version COLLATE "C", package_type COLLATE "C"`,
      [SEVERITIES, id, severity ?? null],
    );

    const cves: ImageCves["cves"] = [];
    for (const row of rows) {
      let cve = cves.at(-1);
      if (cve?.id !== row.cve_id) {
        cve = { id: row.cve_id, title: row.title, severity: row.cve_severity, packages: [] };
        cves.push(cve);
      }
      cve.packages.push(toPackage(row));
    }
    return { image, cves };
  },

  listCves: async (severity: Severity | undefined): Promise<CveSummary[]> => {
    const { rows } = await pool.query<CveSummary>(
      `WITH per_cve AS (
         SELECT cve_id, max(${rank("severity")}) AS rank FROM image_cves GROUP BY cve_id
       )
       SELECT c.id, c.title, ($1::text[])[p.rank] AS severity
       FROM per_cve p JOIN cves c ON c.id = p.cve_id
       WHERE $2::text IS NULL OR ($1::text[])[p.rank] = $2
       ORDER BY p.rank DESC, c.id COLLATE "C"`,
      [SEVERITIES, severity ?? null],
    );
    return rows;
  },

  /** Resolves to undefined when no image currently has a finding for the CVE. */
  getCveImages: async (cveId: string): Promise<CveImages | undefined> => {
    const { rows } = await pool.query<
      PackageColumns & {
        title: string | null;
        description: string | null;
        name: string;
        tag: string;
        scan_status: ScanInfo["scan_status"];
        last_success_at: Date | null;
        image_severity: Severity;
      }
    >(
      `SELECT c.title, c.description, i.name, i.tag, i.scan_status, i.last_success_at,
              ($1::text[])[max(${rank("ic.severity")})
                           OVER (PARTITION BY ic.image_id)] AS image_severity,
              ic.package_name, ic.installed_version, ic.package_type, ic.fixed_version,
              ic.severity
       FROM image_cves ic
       JOIN cves c ON c.id = ic.cve_id
       JOIN images i ON i.id = ic.image_id
       WHERE ic.cve_id = $2
       ORDER BY i.name COLLATE "C", i.tag COLLATE "C", ic.package_name COLLATE "C",
                ic.installed_version COLLATE "C", ic.package_type COLLATE "C"`,
      [SEVERITIES, cveId],
    );
    const first = rows[0];
    if (!first) return undefined;

    const images: CveImages["images"] = [];
    for (const row of rows) {
      let image = images.at(-1);
      if (image?.name !== row.name || image.tag !== row.tag) {
        image = {
          name: row.name,
          tag: row.tag,
          severity: row.image_severity,
          scan_status: row.scan_status,
          last_success_at: row.last_success_at,
          packages: [],
        };
        images.push(image);
      }
      image.packages.push(toPackage(row));
    }
    return {
      cve: { id: cveId, title: first.title, description: first.description },
      images,
    };
  },
});

export type Queries = ReturnType<typeof createQueries>;
