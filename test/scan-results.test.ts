import { afterAll, beforeEach, describe, expect, it } from "vitest";
import { runMigrations } from "../src/db/migrate.js";
import { createPool } from "../src/db/pool.js";
import { insertImages, saveScanFailure, saveScanSuccess } from "../src/db/scan-results.js";
import type { Finding, ParsedReport } from "../src/scanner/parse-report.js";
import { TEST_DATABASE_URL } from "./database-url.js";

const pool = createPool(TEST_DATABASE_URL);
const alpine = { name: "alpine", tag: "3.12" };
const ubuntu = { name: "ubuntu", tag: "20.04" };

const finding = (cveId: string, overrides: Partial<Finding> = {}): Finding => ({
  cveId,
  packageName: "zlib",
  installedVersion: "1.0",
  packageType: "alpine",
  fixedVersion: null,
  severity: "HIGH",
  ...overrides,
});

const report = (...ids: string[]): ParsedReport => ({
  cves: ids.map((id) => ({ id, title: `title ${id}`, description: null })),
  findings: ids.map((id) => finding(id)),
});

const findingsOf = async (name: string): Promise<string[]> => {
  const { rows } = await pool.query<{ cve_id: string }>(
    `SELECT cve_id FROM image_cves JOIN images ON images.id = image_id
     WHERE name = $1 ORDER BY cve_id`,
    [name],
  );
  return rows.map((row) => row.cve_id);
};

const imageRow = async (name: string) => {
  const { rows } = await pool.query("SELECT * FROM images WHERE name = $1", [name]);
  return rows[0];
};

beforeEach(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await runMigrations(pool);
  await insertImages(pool, [alpine, ubuntu]);
});

afterAll(async () => {
  await pool.end();
});

describe("scan results", () => {
  it("inserts images once and keeps their status", async () => {
    await saveScanFailure(pool, alpine, "boom");
    await insertImages(pool, [alpine, ubuntu]);

    const { rows } = await pool.query("SELECT name, scan_status FROM images ORDER BY name");
    expect(rows).toEqual([
      { name: "alpine", scan_status: "failed" },
      { name: "ubuntu", scan_status: "pending" },
    ]);
  });

  it("replaces only that image's findings", async () => {
    await saveScanSuccess(pool, ubuntu, report("CVE-1"));
    await saveScanSuccess(pool, alpine, report("CVE-1", "CVE-2"));
    await saveScanSuccess(pool, alpine, report("CVE-3"));

    expect(await findingsOf("alpine")).toEqual(["CVE-3"]);
    expect(await findingsOf("ubuntu")).toEqual(["CVE-1"]);
    const row = await imageRow("alpine");
    expect(row).toMatchObject({ scan_status: "success", last_error: null });
    expect(row.last_success_at).toEqual(row.last_scanned_at);
  });

  it("stores every finding field", async () => {
    const stored = finding("CVE-1", { fixedVersion: "1.1", severity: "UNKNOWN" });
    await saveScanSuccess(pool, alpine, { ...report("CVE-1"), findings: [stored] });

    const { rows } = await pool.query(
      `SELECT cve_id, package_name, installed_version, package_type, fixed_version, severity
       FROM image_cves`,
    );
    expect(rows).toEqual([
      {
        cve_id: "CVE-1",
        package_name: "zlib",
        installed_version: "1.0",
        package_type: "alpine",
        fixed_version: "1.1",
        severity: "UNKNOWN",
      },
    ]);
  });

  it("clears the findings after a successful scan with none", async () => {
    await saveScanSuccess(pool, alpine, report("CVE-1"));
    await saveScanSuccess(pool, alpine, report());
    expect(await findingsOf("alpine")).toEqual([]);
  });

  it("keeps the last good findings after a failed scan", async () => {
    await saveScanSuccess(pool, alpine, report("CVE-1"));
    const before = await imageRow("alpine");
    await saveScanFailure(pool, alpine, "x".repeat(5000));

    expect(await findingsOf("alpine")).toEqual(["CVE-1"]);
    const after = await imageRow("alpine");
    expect(after.scan_status).toBe("failed");
    expect(after.last_error).toHaveLength(2000);
    expect(after.last_success_at).toEqual(before.last_success_at);
    expect(after.last_scanned_at > before.last_scanned_at).toBe(true);
  });

  it("rolls everything back when a write fails part way", async () => {
    await saveScanSuccess(pool, alpine, report("CVE-1"));
    const before = await imageRow("alpine");
    // The finding refers to a CVE that is not saved, which breaks the foreign key.
    const broken = { cves: report("CVE-2").cves, findings: [finding("CVE-missing")] };

    await expect(saveScanSuccess(pool, alpine, broken)).rejects.toThrow("foreign key");

    expect(await findingsOf("alpine")).toEqual(["CVE-1"]);
    expect(await imageRow("alpine")).toEqual(before);
    const { rows } = await pool.query("SELECT id FROM cves");
    expect(rows).toEqual([{ id: "CVE-1" }]);
  });

  it("never erases CVE text with an empty value, and takes newer text", async () => {
    const withText = (title: string | null, description: string | null): ParsedReport => ({
      cves: [{ id: "CVE-1", title, description }],
      findings: [finding("CVE-1")],
    });
    const stored = async () =>
      (await pool.query("SELECT title, description FROM cves")).rows[0];

    await saveScanSuccess(pool, alpine, withText("old title", "old description"));
    await saveScanSuccess(pool, ubuntu, withText("new title", null));
    expect(await stored()).toEqual({ title: "new title", description: "old description" });

    await saveScanSuccess(pool, alpine, withText(null, null));
    expect(await stored()).toEqual({ title: "new title", description: "old description" });
  });
});
