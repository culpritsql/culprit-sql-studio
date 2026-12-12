import { expect, test } from "bun:test";
import type { PlanInsight } from "../gen/PlanInsight";
import type { PlanView } from "../gen/PlanView";
import { partial } from "../test/fixtures";
import { progressPlan } from "../test/query-progress";
import { planForFile } from "./plan-file";
import { exportable } from "./plans";

function scanInsight(): PlanInsight {
  return partial<PlanInsight>({
    rule: "scan-filter", severity: "low", nodes: [7], scan_context: false, fix_sql: "Rendered advice",
  });
}

test("explicit JSON and the copy fallback save plan evidence without serializing rendered advice", () => {
  const plan = progressPlan();
  plan.insights = { scan_context: false, items: [scanInsight()], note: null };
  plan.view = partial<PlanView>({ kind: "actual" });
  plan.raw = "Native plan";
  const item = { id: "p", name: "One plan", origin: "Pasted", plan };
  expect(exportable(item).contents).toBe(plan.raw);
  for (const raw of ["Native plan", null]) {
    const current = { ...item, plan: { ...plan, raw } };
    const file = raw ? exportable(current, "json") : exportable(current);
    expect(file.name).toBe("One plan.plan.json");
    expect(file.native).toBe(false);
    const saved = JSON.parse(file.contents);
    expect(saved).toMatchObject({ raw, root: plan.root, engine: plan.engine, plan_version: 1, facts: plan.facts });
    expect(saved).not.toHaveProperty("view");
    expect(saved).not.toHaveProperty("insights");
  }
  expect(plan.insights.items[0]?.fix_sql).toBe("Rendered advice");
});

test("saved restrictions retain scan context, node identity and severity with SQL withheld", () => {
  const plan = progressPlan();
  const scan = scanInsight();
  for (const context of [true, undefined]) {
    plan.insights = { scan_context: context, note: null, items: [] };
    expect(planForFile(plan).insights).toEqual(plan.insights);
    plan.insights.items = [scan];
    expect(planForFile(plan).insights?.items).toEqual([{ ...scan, fix_sql: null }]);
  }
  const missing = { ...scan, nodes: [9] };
  delete missing.scan_context;
  const withheld = { ...scan, nodes: [10], fix_sql: null };
  plan.insights = { scan_context: false, note: null, items: [scan, missing, withheld] };
  expect(planForFile(plan).insights?.items).toEqual([{ ...missing, fix_sql: null }, withheld]);
});
