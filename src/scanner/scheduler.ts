export interface Scheduler {
  /** Aborts the running task and resolves once it has settled. */
  stop: () => Promise<void>;
}

export const startScheduler = (
  task: (signal: AbortSignal) => Promise<void>,
  intervalMs: number,
): Scheduler => {
  const controller = new AbortController();
  let running: Promise<void> | undefined;

  const tick = (): void => {
    if (running) {
      console.warn("Previous scan cycle is still running, skipping this one");
      return;
    }
    running = task(controller.signal)
      .catch((error: unknown) => {
        console.error("Scan cycle failed:", error);
      })
      .finally(() => {
        running = undefined;
      });
  };

  tick();
  const timer = setInterval(tick, intervalMs);

  return {
    stop: async () => {
      clearInterval(timer);
      controller.abort();
      await running;
    },
  };
};
