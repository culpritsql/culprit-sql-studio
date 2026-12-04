import { expect, test } from "bun:test";
import type { Plan } from "../gen/Plan";
import { partial } from "../test/fixtures";
import { QueryPlanReads } from "./query-plan-reads";

function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}

const plan = partial<Plan>({ plan_version: 1, kind: "estimated" });
const contended = { code: "query_failed", message: "busy", hint: null, detail: "source-admission-busy" };

test("an old plan settles before the latest selection reads, skipping intermediate rows", async () => {
  const reads = new QueryPlanReads();
  const first = deferred<Plan>();
  const started: string[] = [];
  const owner = new AbortController();
  const next = new AbortController();
  const running = reads.read(() => { started.push("first"); return first.promise; }, owner.signal);
  await Promise.resolve();
  owner.abort();
  const skipped = reads.read(async () => { started.push("skipped"); return plan; }, next.signal);
  next.abort();
  const last = reads.read(async () => { started.push("last"); return plan; }, new AbortController().signal);
  expect(started).toEqual(["first"]);
  first.resolve(plan);
  await running;
  await expect(skipped).rejects.toThrow();
  expect(await last).toBe(plan);
  expect(started).toEqual(["first", "last"]);
});

test("only contention before admission retries automatically", async () => {
  const reads = new QueryPlanReads();
  let attempts = 0;
  const result = await reads.read(async () => {
    if (++attempts === 1) throw contended;
    return plan;
  }, new AbortController().signal);
  expect(result).toBe(plan);
  expect(attempts).toBe(2);
  const fault = { ...contended, detail: { "collection-stopped": "cancellation-unconfirmed" } };
  let failures = 0;
  await expect(reads.read(async () => { failures++; throw fault; }, new AbortController().signal)).rejects.toEqual(fault);
  expect(failures).toBe(1);
});

test("closing the Plan tab releases its pending admission retry", async () => {
  const reads = new QueryPlanReads();
  const owner = new AbortController();
  const tried = deferred<void>();
  let attempts = 0;
  const pending = reads.read(async () => { attempts++; tried.resolve(); throw contended; }, owner.signal);
  await tried.promise;
  owner.abort();
  await expect(pending).rejects.toThrow();
  expect(await reads.read(async () => plan, new AbortController().signal)).toBe(plan);
  expect(attempts).toBe(1);
});
