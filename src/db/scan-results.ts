import type pg from "pg";
import type { ImageRef } from "../scanner/images.js";
import type { ParsedReport } from "../scanner/parse-report.js";

const MAX_ERROR_LENGTH = 2000;

export const insertImages = async (pool: pg.Pool, images: readonly ImageRef[]): Promise<void> => {
  await pool.query(
    `INSERT INTO images (name, tag)
     SELECT * FROM unnest($1::text[], $2::text[])
     ON CONFLICT (name, tag) DO NOTHING`,
    [images.map((image) => image.name), images.map((image) => image.tag)],
  );
};

/** Replaces the image's findings and marks it successful, all or nothing. */
export const saveScanSuccess = async (
  pool: pg.Pool,
  image: ImageRef,
  { cves, findings }: ParsedReport,
): Promise<void> => {
  const client = await pool.connect();
  try {
    await client.query("BEGIN");
    const { rows } = await client.query<{ id: number }>(
      `UPDATE images
       SET scan_status = 'success', last_scanned_at = now(), last_success_at = now(),
           last_error = NULL
       WHERE name = $1 AND tag = $2
       RETURNING id`,
      [image.name, image.tag],
    );
    const imageId = rows[0]?.id;
    if (imageId === undefined) throw new Error(`Unknown image ${image.name}:${image.tag}`);

    await client.query(
      `INSERT INTO cves (id, title, description)
       SELECT * FROM unnest($1::text[], $2::text[], $3::text[])
       ON CONFLICT (id) DO UPDATE SET
         title       = COALESCE(EXCLUDED.title, cves.title),
         description = COALESCE(EXCLUDED.description, cves.description)`,
      [
        cves.map((cve) => cve.id),
        cves.map((cve) => cve.title),
        cves.map((cve) => cve.description),
      ],
    );
    await client.query("DELETE FROM image_cves WHERE image_id = $1", [imageId]);
    await client.query(
      `INSERT INTO image_cves (image_id, cve_id, package_name, installed_version,
                               package_type, fixed_version, severity)
       SELECT $1, * FROM unnest($2::text[], $3::text[], $4::text[], $5::text[],
                                $6::text[], $7::text[])`,
      [
        imageId,
        findings.map((finding) => finding.cveId),
        findings.map((finding) => finding.packageName),
        findings.map((finding) => finding.installedVersion),
        findings.map((finding) => finding.packageType),
        findings.map((finding) => finding.fixedVersion),
        findings.map((finding) => finding.severity),
      ],
    );
    await client.query("COMMIT");
    client.release();
  } catch (error) {
    // Destroying the connection rolls back the open transaction.
    client.release(true);
    throw error;
  }
};

export const saveScanFailure = async (
  pool: pg.Pool,
  image: ImageRef,
  message: string,
): Promise<void> => {
  await pool.query(
    `UPDATE images
     SET scan_status = 'failed', last_scanned_at = now(), last_error = $3
     WHERE name = $1 AND tag = $2`,
    [image.name, image.tag, message.slice(0, MAX_ERROR_LENGTH)],
  );
};
