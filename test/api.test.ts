import { once } from "node:events";
import type { Server } from "node:http";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createApp } from "../src/api/app.js";
import { runMigrations } from "../src/db/migrate.js";
import { pingDatabase } from "../src/db/ping.js";
import { createPool } from "../src/db/pool.js";
import { createQueries } from "../src/db/queries.js";
import { insertImages, saveScanFailure, saveScanSuccess } from "../src/db/scan-results.js";
import type { Finding, ParsedReport } from "../src/scanner/parse-report.js";
import type { Severity } from "../src/shared/severity.js";
import { TEST_DATABASE_URL } from "./database-url.js";

const pool = createPool(TEST_DATABASE_URL);
let server: Server;
let baseUrl: string;

const nginx = { name: "nginx", tag: "1.19" };
const alpine = { name: "alpine", tag: "3.12" };
const mysql = { name: "mysql", tag: "8.0" };
const ubuntu = { name: "ubuntu", tag: "20.04" };

const finding = (
  cveId: string,
  packageName: string,
  severity: Severity,
  fixedVersion: string | null = null,
): Finding => ({
  cveId,
  packageName,
  installedVersion: "1.0",
  packageType: "debian",
  fixedVersion,
  severity,
});

const report = (findings: Finding[], titles: Record<string, string> = {}): ParsedReport => ({
  cves: [...new Set(findings.map((f) => f.cveId))].map((id) => ({
    id,
    title: titles[id] ?? `title ${id}`,
    description: `description ${id}`,
  })),
  findings,
});

const get = async (path: string): Promise<{ status: number; body: unknown }> => {
  const response = await fetch(`${baseUrl}${path}`);
  return { status: response.status, body: await response.json() };
};

beforeAll(async () => {
  await pool.query("DROP SCHEMA public CASCADE; CREATE SCHEMA public");
  await runMigrations(pool);
  await insertImages(pool, [nginx, alpine, mysql, ubuntu]);

  await saveScanSuccess(
    pool,
    nginx,
    report([
      // One CVE in two packages, both HIGH.
      finding("CVE-2000-0001", "libc6", "HIGH", "2.0"),
      finding("CVE-2000-0001", "libc-bin", "HIGH", "2.0"),
      // One CVE with two severities inside one image: it counts once, as CRITICAL.
      finding("CVE-2000-0002", "p1", "MEDIUM"),
      finding("CVE-2000-0002", "p2", "CRITICAL"),
      finding("CVE-2000-0003", "zlib", "LOW"),
      finding("CVE-2000-0004", "zlib", "UNKNOWN"),
      finding("GHSA-abcd-1234-wxyz", "left-pad", "LOW"),
    ]),
  );
  // The same CVE rated lower here than in nginx.
  await saveScanSuccess(pool, alpine, report([finding("CVE-2000-0001", "zlib", "MEDIUM")]));
  await saveScanSuccess(pool, mysql, report([finding("CVE-2000-0005", "mysql", "HIGH")]));
  await saveScanFailure(pool, mysql, "registry unavailable");
  // Leaves a CVE row that no finding refers to.
  await saveScanSuccess(pool, ubuntu, report([finding("CVE-2000-0099", "orphan", "LOW")]));
  await saveScanSuccess(pool, ubuntu, report([]));
  await pool.query("UPDATE images SET scan_status = 'pending' WHERE name = 'ubuntu'");

  server = createApp({
    checkHealth: () => pingDatabase(pool),
    queries: createQueries(pool),
  }).listen(0);
  await once(server, "listening");
  const address = server.address();
  if (address === null || typeof address === "string") throw new Error("No server port");
  baseUrl = `http://127.0.0.1:${address.port}`;
});

afterAll(async () => {
  server.close();
  await pool.end();
});

describe("GET /api/images", () => {
  it("lists images in order with distinct CVE counts per severity", async () => {
    const { status, body } = await get("/api/images");
    expect(status).toBe(200);
    expect(body).toMatchObject({
      images: [
        {
          name: "nginx",
          tag: "1.19",
          scan_status: "success",
          last_error: null,
          // 7 findings, but 5 CVEs, and CVE-2000-0002 counts once at CRITICAL.
          cve_counts: { CRITICAL: 1, HIGH: 1, MEDIUM: 0, LOW: 2, UNKNOWN: 1, total: 5 },
        },
        {
          name: "alpine",
          cve_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 1, LOW: 0, UNKNOWN: 0, total: 1 },
        },
        {
          name: "mysql",
          scan_status: "failed",
          last_error: "registry unavailable",
          cve_counts: { CRITICAL: 0, HIGH: 1, MEDIUM: 0, LOW: 0, UNKNOWN: 0, total: 1 },
        },
        {
          name: "ubuntu",
          scan_status: "pending",
          cve_counts: { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0, total: 0 },
        },
      ],
    });
  });

  it("reports timestamps as ISO strings, null before the first success", async () => {
    const { images } = (await get("/api/images")).body as {
      images: { last_scanned_at: unknown; last_success_at: unknown }[];
    };
    expect(images[0]?.last_scanned_at).toMatch(/^\d{4}-\d\d-\d\dT.*Z$/);
    expect(images[0]?.last_success_at).toMatch(/^\d{4}-\d\d-\d\dT.*Z$/);
  });
});

describe("GET /api/images/:image_name/:tag/cves", () => {
  it("groups findings by CVE, worst first, with packages in order", async () => {
    const { status, body } = await get("/api/images/nginx/1.19/cves");
    expect(status).toBe(200);
    expect(body).toMatchObject({
      image: { name: "nginx", tag: "1.19", scan_status: "success", last_error: null },
      cves: [
        {
          id: "CVE-2000-0002",
          title: "title CVE-2000-0002",
          severity: "CRITICAL",
          packages: [
            { name: "p1", version: "1.0", type: "debian", fixed_version: null, severity: "MEDIUM" },
            { name: "p2", version: "1.0", type: "debian", fixed_version: null, severity: "CRITICAL" },
          ],
        },
        {
          id: "CVE-2000-0001",
          severity: "HIGH",
          packages: [
            { name: "libc-bin", fixed_version: "2.0", severity: "HIGH" },
            { name: "libc6", fixed_version: "2.0", severity: "HIGH" },
          ],
        },
        { id: "CVE-2000-0003", severity: "LOW" },
        { id: "GHSA-abcd-1234-wxyz", severity: "LOW" },
        { id: "CVE-2000-0004", severity: "UNKNOWN" },
      ],
    });
  });

  it("does not include descriptions", async () => {
    const { cves } = (await get("/api/images/nginx/1.19/cves")).body as {
      cves: Record<string, unknown>[];
    };
    expect(cves.every((cve) => !("description" in cve))).toBe(true);
  });

  it("filters by the CVE's highest severity, ignoring case", async () => {
    const ids = async (query: string): Promise<unknown> =>
      ((await get(`/api/images/nginx/1.19/cves${query}`)).body as { cves: { id: string }[] }).cves.map(
        (cve) => cve.id,
      );

    expect(await ids("?severity=critical")).toEqual(["CVE-2000-0002"]);
    expect(await ids("?severity=LOW")).toEqual(["CVE-2000-0003", "GHSA-abcd-1234-wxyz"]);
    expect(await ids("?severity=UNKNOWN")).toEqual(["CVE-2000-0004"]);
    // CVE-2000-0002 has a MEDIUM package, but its highest severity is CRITICAL.
    expect(await ids("?severity=MEDIUM")).toEqual([]);
  });

  it("keeps showing the last good findings of an image whose scan failed", async () => {
    const { status, body } = await get("/api/images/mysql/8.0/cves");
    expect(status).toBe(200);
    expect(body).toMatchObject({
      image: { scan_status: "failed", last_error: "registry unavailable" },
      cves: [{ id: "CVE-2000-0005", severity: "HIGH" }],
    });
  });

  it("returns an empty list for an image that has not been scanned", async () => {
    const { status, body } = await get("/api/images/ubuntu/20.04/cves");
    expect(status).toBe(200);
    expect(body).toMatchObject({ image: { scan_status: "pending" }, cves: [] });
  });

  it("returns 404 for an image that is not scanned, and matches names exactly", async () => {
    for (const path of ["/api/images/nginx/9.9/cves", "/api/images/NGINX/1.19/cves"]) {
      expect(await get(path)).toEqual({
        status: 404,
        body: { error: expect.stringContaining("not found") },
      });
    }
  });
});

describe("GET /api/cves", () => {
  it("lists each CVE once at its highest severity across images, worst first", async () => {
    const { status, body } = await get("/api/cves");
    expect(status).toBe(200);
    expect(body).toEqual({
      cves: [
        { id: "CVE-2000-0002", title: "title CVE-2000-0002", severity: "CRITICAL" },
        { id: "CVE-2000-0001", title: "title CVE-2000-0001", severity: "HIGH" },
        { id: "CVE-2000-0005", title: "title CVE-2000-0005", severity: "HIGH" },
        { id: "CVE-2000-0003", title: "title CVE-2000-0003", severity: "LOW" },
        { id: "GHSA-abcd-1234-wxyz", title: "title GHSA-abcd-1234-wxyz", severity: "LOW" },
        { id: "CVE-2000-0004", title: "title CVE-2000-0004", severity: "UNKNOWN" },
      ],
    });
  });

  it("filters on the highest severity, and leaves out CVEs with no findings", async () => {
    const ids = async (query: string): Promise<unknown> =>
      ((await get(`/api/cves${query}`)).body as { cves: { id: string }[] }).cves.map((cve) => cve.id);

    expect(await ids("?severity=high")).toEqual(["CVE-2000-0001", "CVE-2000-0005"]);
    // CVE-2000-0001 is MEDIUM in alpine, but HIGH in nginx.
    expect(await ids("?severity=MEDIUM")).toEqual([]);
    expect(await ids("?severity=UNKNOWN")).toEqual(["CVE-2000-0004"]);
    expect(await ids("")).not.toContain("CVE-2000-0099");
  });
});

describe("GET /api/cves/:cve_id/images", () => {
  it("lists the affected images with packages and freshness", async () => {
    const { status, body } = await get("/api/cves/CVE-2000-0001/images");
    expect(status).toBe(200);
    expect(body).toMatchObject({
      cve: {
        id: "CVE-2000-0001",
        title: "title CVE-2000-0001",
        description: "description CVE-2000-0001",
      },
      images: [
        {
          name: "alpine",
          tag: "3.12",
          severity: "MEDIUM",
          scan_status: "success",
          packages: [{ name: "zlib", severity: "MEDIUM" }],
        },
        {
          name: "nginx",
          tag: "1.19",
          severity: "HIGH",
          packages: [{ name: "libc-bin" }, { name: "libc6" }],
        },
      ],
    });
    const { images } = (body as { images: { last_success_at: unknown }[] });
    expect(images.every((image) => typeof image.last_success_at === "string")).toBe(true);
  });

  it("shows an image's highest severity when its packages differ", async () => {
    const { body } = await get("/api/cves/CVE-2000-0002/images");
    expect(body).toMatchObject({ images: [{ name: "nginx", severity: "CRITICAL" }] });
  });

  it("shows the failed status of an image that still has old findings", async () => {
    const { body } = await get("/api/cves/CVE-2000-0005/images");
    expect(body).toMatchObject({ images: [{ name: "mysql", scan_status: "failed" }] });
  });

  it("matches IDs exactly, including non-CVE IDs", async () => {
    expect((await get("/api/cves/GHSA-abcd-1234-wxyz/images")).status).toBe(200);
    for (const id of ["ghsa-abcd-1234-wxyz", "cve-2000-0001", "CVE-1999-0000", "CVE-2000-0099"]) {
      expect((await get(`/api/cves/${id}/images`)).status).toBe(404);
    }
  });
});

describe("errors", () => {
  it.each(["/api/images/nginx/1.19/cves", "/api/cves"])(
    "rejects a bad severity on %s with 400 and the allowed values",
    async (path) => {
      for (const query of ["?severity=URGENT", "?severity=", "?severity=HIGH&severity=LOW"]) {
        const { status, body } = await get(`${path}${query}`);
        expect(status).toBe(400);
        expect(body).toEqual({ error: expect.any(String) });
      }
      const { body } = await get(`${path}?severity=URGENT`);
      expect(body).toEqual({
        error: 'Unknown severity "URGENT". Allowed: UNKNOWN, LOW, MEDIUM, HIGH, CRITICAL',
      });
    },
  );

  it("rejects a NUL byte and a bad URL encoding with 400, not 500", async () => {
    expect((await get("/api/cves/CVE%00/images")).status).toBe(400);
    expect((await get("/api/images/nginx%00/1.19/cves")).status).toBe(400);
    expect((await get("/api/cves/%E0%A4%A/images")).status).toBe(400);
  });

  it("answers unknown routes and methods with a JSON 404", async () => {
    expect(await get("/api/nothing")).toEqual({ status: 404, body: { error: "Not found" } });
    expect(await get("/api/images/nginx/cves")).toMatchObject({ status: 404 });
    const post = await fetch(`${baseUrl}/api/images`, { method: "POST" });
    expect(post.status).toBe(404);
    expect(await post.json()).toEqual({ error: "Not found" });
  });
});
