import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { runCycle, type CycleDependencies } from "../../src/scanner/cycle.js";
import type { Trivy } from "../../src/scanner/trivy.js";

const images = [
  { name: "first", tag: "1" },
  { name: "second", tag: "2" },
  { name: "third", tag: "3" },
];
const emptyReport = { SchemaVersion: 2, ArtifactName: "x" };

const setup = (trivy: Partial<Trivy> = {}) => {
  const events: string[] = [];
  const dependencies: CycleDependencies = {
    images,
    trivy: {
      updateDatabase: async () => {
        events.push("update");
      },
      hasDatabase: async () => true,
      scanImage: async (image) => {
        events.push(`start ${image}`);
        await new Promise((resolve) => setTimeout(resolve, 5));
        events.push(`end ${image}`);
        return emptyReport;
      },
      ...trivy,
    },
    saveSuccess: async (image) => {
      events.push(`success ${image.name}`);
    },
    saveFailure: async (image, message) => {
      events.push(`failure ${image.name}: ${message}`);
    },
  };
  return { events, dependencies };
};

const signal = new AbortController().signal;

beforeEach(() => {
  for (const method of ["log", "warn", "error"] as const) {
    vi.spyOn(console, method).mockImplementation(() => {});
  }
});

afterEach(() => {
  vi.restoreAllMocks();
});

describe("runCycle", () => {
  it("updates the database, then scans and saves one image at a time", async () => {
    const { events, dependencies } = setup();
    await runCycle(dependencies, signal);
    expect(events).toEqual([
      "update",
      "start first:1",
      "end first:1",
      "success first",
      "start second:2",
      "end second:2",
      "success second",
      "start third:3",
      "end third:3",
      "success third",
    ]);
  });

  it("carries on after a failed scan and an invalid report", async () => {
    const { events, dependencies } = setup({
      scanImage: async (image) => {
        if (image === "first:1") throw new Error("image not found");
        return image === "second:2" ? {} : emptyReport;
      },
    });
    await runCycle(dependencies, signal);
    expect(events).toEqual([
      "update",
      "failure first: image not found",
      expect.stringContaining("failure second: Invalid Trivy report"),
      "success third",
    ]);
  });

  it("records a failed save and carries on, even if recording also fails", async () => {
    const { events, dependencies } = setup();
    dependencies.saveSuccess = async (image) => {
      if (image.name !== "third") throw new Error("write failed");
      events.push("success third");
    };
    dependencies.saveFailure = async (image) => {
      events.push(`failure ${image.name}`);
      throw new Error("database down");
    };
    await runCycle(dependencies, signal);
    expect(events.filter((event) => !/^(start|end|update)/.test(event))).toEqual([
      "failure first",
      "failure second",
      "success third",
    ]);
  });

  it("scans with the old database if the update fails", async () => {
    const { events, dependencies } = setup({
      updateDatabase: async () => {
        throw new Error("offline");
      },
    });
    await runCycle(dependencies, signal);
    expect(events.filter((event) => event.startsWith("success"))).toHaveLength(3);
  });

  it("fails every image if there is no database at all", async () => {
    const { events, dependencies } = setup({
      updateDatabase: async () => {
        throw new Error("offline");
      },
      hasDatabase: async () => false,
    });
    await runCycle(dependencies, signal);
    expect(events).toEqual(
      images.map(({ name }) => `failure ${name}: Vulnerability database unavailable: offline`),
    );
  });

  it.each(["throws", "returns"])(
    "records nothing and stops when aborted and the scan %s",
    async (outcome) => {
      const controller = new AbortController();
      const { events, dependencies } = setup({
        scanImage: async () => {
          controller.abort();
          if (outcome === "throws") throw new Error("Trivy was aborted");
          return emptyReport;
        },
      });
      await runCycle(dependencies, controller.signal);
      expect(events).toEqual(["update"]);
    },
  );
});
