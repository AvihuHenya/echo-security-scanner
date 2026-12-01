import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { parseTrivyReport } from "../../src/scanner/parse-report.js";

const fixture = async (name: string): Promise<unknown> => {
  return JSON.parse(await readFile(new URL(`../fixtures/${name}.json`, import.meta.url), "utf8"));
};

const report = (vulnerability: Record<string, unknown>): unknown => {
  return {
    SchemaVersion: 2,
    ArtifactName: "example:1",
    Results: [{ Vulnerabilities: [vulnerability] }],
  };
};

const minimal = { VulnerabilityID: "CVE-2000-0001", PkgName: "pkg" };

describe("parseTrivyReport", () => {
  it("extracts the CVE and finding from a real scan", async () => {
    const { cves, findings } = parseTrivyReport(await fixture("alpine-3.12"));

    expect(findings).toEqual([
      {
        cveId: "CVE-2022-37434",
        packageName: "zlib",
        installedVersion: "1.2.12-r0",
        packageType: "alpine",
        fixedVersion: "1.2.12-r2",
        severity: "CRITICAL",
      },
    ]);
    expect(cves).toHaveLength(1);
    expect(cves[0]?.id).toBe("CVE-2022-37434");
    expect(cves[0]?.title).toContain("zlib");
    expect(cves[0]?.description).toContain("inflateGetHeader");
  });

  it("keeps one finding per key: highest severity, then the one with a fix", async () => {
    const { cves, findings } = parseTrivyReport(await fixture("duplicate-findings"));

    expect(
      findings.map((f) => [f.cveId, f.installedVersion, f.severity, f.fixedVersion]),
    ).toEqual([
      ["CVE-2000-0001", "1.0.0", "HIGH", null],
      ["CVE-2000-0001", "2.0.0", "LOW", null],
      ["CVE-2000-0002", "1.0.0", "LOW", "1.0.1"],
    ]);
    expect(cves).toEqual([
      { id: "CVE-2000-0001", title: "Example title", description: null },
      { id: "CVE-2000-0002", title: null, description: null },
    ]);
  });

  it("defaults missing optional fields", () => {
    expect(parseTrivyReport(report(minimal)).findings).toEqual([
      {
        cveId: "CVE-2000-0001",
        packageName: "pkg",
        installedVersion: "",
        packageType: "",
        fixedVersion: null,
        severity: "UNKNOWN",
      },
    ]);
  });

  it("stores empty optional text as null", () => {
    const { cves, findings } = parseTrivyReport(
      report({ ...minimal, FixedVersion: "", Title: "", Description: "" }),
    );
    expect(findings[0]?.fixedVersion).toBeNull();
    expect(cves[0]).toEqual({ id: "CVE-2000-0001", title: null, description: null });
  });

  it.each(["NEGLIGIBLE", "high", "", 4, null])("maps severity %j to UNKNOWN", (severity) => {
    const { findings } = parseTrivyReport(report({ ...minimal, Severity: severity }));
    expect(findings[0]?.severity).toBe("UNKNOWN");
  });

  it("returns nothing for an image with no vulnerabilities", async () => {
    const empty = { cves: [], findings: [] };
    expect(parseTrivyReport(await fixture("clean-image"))).toEqual(empty);
    expect(parseTrivyReport({ SchemaVersion: 2, ArtifactName: "example:1" })).toEqual(empty);
  });

  it("rejects the whole report when one finding is malformed", async () => {
    const input = await fixture("missing-vulnerability-id");
    expect(() => parseTrivyReport(input)).toThrow("VulnerabilityID");
  });

  it.each([
    ["an empty VulnerabilityID", report({ ...minimal, VulnerabilityID: "" })],
    ["a missing PkgName", report({ VulnerabilityID: "CVE-2000-0001" })],
    ["an empty PkgName", report({ ...minimal, PkgName: "" })],
    ["a non-text InstalledVersion", report({ ...minimal, InstalledVersion: 1 })],
    ["an empty object", {}],
    ["another schema version", { SchemaVersion: 3, ArtifactName: "example:1" }],
    ["a missing ArtifactName", { SchemaVersion: 2 }],
    ["Results that is not a list", { SchemaVersion: 2, ArtifactName: "a:1", Results: {} }],
    ["null", null],
  ])("rejects %s", (_case, input) => {
    expect(() => parseTrivyReport(input)).toThrow();
  });
});
