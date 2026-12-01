import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { startScheduler } from "../../src/scanner/scheduler.js";

beforeEach(() => {
  vi.useFakeTimers();
  vi.spyOn(console, "warn").mockImplementation(() => {});
  vi.spyOn(console, "error").mockImplementation(() => {});
});

afterEach(() => {
  vi.useRealTimers();
  vi.restoreAllMocks();
});

describe("startScheduler", () => {
  it("runs immediately and then at a fixed rate", async () => {
    const startedAt: number[] = [];
    const origin = Date.now();
    const scheduler = startScheduler(async () => {
      startedAt.push(Date.now() - origin);
      await new Promise((resolve) => setTimeout(resolve, 400));
    }, 1000);

    await vi.advanceTimersByTimeAsync(2500);
    expect(startedAt).toEqual([0, 1000, 2000]);
    await scheduler.stop();
  });

  it("skips ticks while a cycle is still running", async () => {
    const startedAt: number[] = [];
    const origin = Date.now();
    const scheduler = startScheduler(async () => {
      startedAt.push(Date.now() - origin);
      await new Promise((resolve) => setTimeout(resolve, 1500));
    }, 1000);

    await vi.advanceTimersByTimeAsync(4500);
    expect(startedAt).toEqual([0, 2000, 4000]);
    expect(console.warn).toHaveBeenCalledTimes(2);
    const stopped = scheduler.stop();
    await vi.advanceTimersByTimeAsync(1500);
    await stopped;
  });

  it("keeps scheduling after a cycle throws", async () => {
    const task = vi.fn(async () => {
      throw new Error("boom");
    });
    const scheduler = startScheduler(task, 1000);
    await vi.advanceTimersByTimeAsync(1000);
    expect(task).toHaveBeenCalledTimes(2);
    await scheduler.stop();
  });

  it("on stop, aborts the running cycle, waits for it and schedules no more", async () => {
    let finished = false;
    const task = vi.fn(async (signal: AbortSignal) => {
      await new Promise((resolve) => signal.addEventListener("abort", resolve));
      finished = true;
    });
    const scheduler = startScheduler(task, 1000);

    await scheduler.stop();
    expect(finished).toBe(true);
    await vi.advanceTimersByTimeAsync(5000);
    expect(task).toHaveBeenCalledTimes(1);
  });
});
