import { expect, test } from "bun:test";
import { desktopRejection, errorMessage } from "./api";
import { liveFailure } from "./use-live-sessions";
import { pollResource } from "./use-resource";

const nextTimer = () => new Promise<void>((resolve) => setTimeout(resolve, 0));

test("Live grants native detail only on the initial explicit read and never overlaps requests", async () => {
  const started = Promise.withResolvers<void>();
  const first = Promise.withResolvers<void>();
  const stopped = Promise.withResolvers<void>();
  const starts: boolean[] = [];
  const details: (string | undefined)[] = [];
  const retire = pollResource({
    intervalMs: 0,
    load: async (initial) => {
      starts.push(initial);
      started.resolve();
      if (initial) await first.promise;
      throw desktopRejection({ code: "query_failed", message: "failed", hint: null }, "native");
    },
    classify: liveFailure,
    publish: (result) => {
      if (result.status === "error") details.push(result.error.nativeDetail);
      if (details.length < 2) return "repeat";
      stopped.resolve();
      return "stop";
    },
  });
  try {
    await started.promise;
    await nextTimer();
    expect(starts).toEqual([true]);
    first.resolve();
    await stopped.promise;
    await nextTimer();
    expect(starts).toEqual([true, false]);
    expect(details).toEqual(["native", undefined]);
  } finally { retire(); }
});

test("retiring a pending poll withholds late values and failures and schedules no retry", async () => {
  for (const fail of [false, true]) {
    const started = Promise.withResolvers<AbortSignal>();
    const pending = Promise.withResolvers<string>();
    let starts = 0;
    let publications = 0;
    const retire = pollResource({
      intervalMs: 0,
      load: (_, signal) => {
        starts++;
        started.resolve(signal);
        return pending.promise;
      },
      classify: errorMessage,
      publish: () => { publications++; return "repeat"; },
    });
    const signal = await started.promise;
    retire();
    expect(signal.aborted).toBe(true);
    if (fail) pending.reject(new Error("retired"));
    else pending.resolve("retired");
    await nextTimer();
    expect(starts).toBe(1);
    expect(publications).toBe(0);
  }
});

test("retirement cancels a queued retry and an unstarted first read", async () => {
  let starts = 0;
  const settled = Promise.withResolvers<void>();
  const start = () => pollResource({
    intervalMs: 0,
    load: async () => ++starts,
    classify: errorMessage,
    publish: () => { settled.resolve(); return "repeat"; },
  });
  start()();
  const retire = start();
  await settled.promise;
  retire();
  retire();
  await nextTimer();
  expect(starts).toBe(1);
});
