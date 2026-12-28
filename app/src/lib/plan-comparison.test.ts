import { expect, test } from "bun:test";
import type { Plan } from "../gen/Plan";
import type { PlanDiff } from "../gen/PlanDiff";
import { partial } from "../test/fixtures";
import { desktopPlans, type PlansApi } from "./api/plans";
import type { Invoke } from "./owned-requests";
import { comparePlans, comparisonFor } from "./plan-comparison";
import type { LoadedPlan, PlanSource } from "./plans";

function side(id: string): LoadedPlan & { source: PlanSource } {
  return {
    id, name: "same", origin: id,
    plan: partial<Plan>({ engine: "postgres", raw: id }),
    source: { target: { name: "scan", preference_scope: "saved-1" }, reportId: id, queryId: "query", planId: null },
  };
}

test("comparison sends original workload selections in side order and omits unrelated scan sources and raw payloads", async () => {
  const a = side("a");
  const b = side("b");
  b.comparisonSource = b.source;
  const pair = comparisonFor(a, b);
  expect(pair.nameA).not.toBe(pair.nameB);
  expect(comparisonFor(b, a).sources).toEqual([b.comparisonSource, null]);

  const calls: unknown[] = [];
  const result = partial<PlanDiff>({ same_shape: true });
  const client = desktopPlans((async (command, args) => {
    calls.push({ command, args });
    return result;
  }) as Invoke);
  expect(await comparePlans(pair, new AbortController().signal, async () => client)).toBe(result);
  expect(calls).toEqual([{
    command: "diff_plans",
    args: { a: { ...a.plan, raw: null }, b: { ...b.plan, raw: null }, nameA: pair.nameA, nameB: pair.nameB, sources: [null, b.source] },
  }]);
  expect(a.plan.raw).toBe("a");
});

test("changing sides while the client loads prevents a stale comparison from starting", async () => {
  const owner = new AbortController();
  const client = Promise.withResolvers<Pick<PlansApi, "diffPlans">>();
  let started = false;
  const pending = comparePlans(comparisonFor(side("a"), side("b")), owner.signal, () => client.promise);
  owner.abort();
  client.resolve({ diffPlans: async () => { started = true; return partial<PlanDiff>({}); } });
  await expect(pending).rejects.toHaveProperty("name", "AbortError");
  expect(started).toBe(false);
});

test("a retired desktop comparison discards a late native reply", async () => {
  const owner = new AbortController();
  const reply = Promise.withResolvers<PlanDiff>();
  const client = desktopPlans((() => reply.promise) as Invoke);
  const a = side("a");
  const b = side("b");
  const pending = client.diffPlans(a.plan, b.plan, a.name, b.name, null, owner.signal);
  owner.abort();
  reply.resolve(partial<PlanDiff>({ same_shape: true }));
  await expect(pending).rejects.toHaveProperty("name", "AbortError");
});
