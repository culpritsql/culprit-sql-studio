import { expect, test } from "bun:test";
import yugabyte from "../../../../fixtures/demo/yugabyte-demo.report.json";
import type { Report } from "../../gen/Report";
import { fromRust } from "../../test/fixtures";
import { progressPlan } from "../../test/query-progress";
import { UnsupportedEngineError } from "../engines";
import { planForFile } from "../plan-file";
import { planSamples } from "../plan-samples";
import { parseDemoPlan } from "./plan";

test("the browser demo admits the plan tree without treating imported SQL or view data as its own advice", async () => {
  const saved = progressPlan("Imported operator");
  for (const sql of ["untrusted text", { parts: [{ value: "private" }] }]) {
    const imported = await parseDemoPlan(JSON.stringify({
      ...saved, insights: { items: [{ fix_sql: sql }] }, view: { kind: "untrusted" },
    }));
    expect(imported?.root).toEqual(saved.root);
    expect(imported?.insights).toEqual({ scan_context: true, items: [], note: null });
    expect(imported).not.toHaveProperty("view");
  }
});

test("a saved comparison sample recovers the bundled view only if all its evidence still matches", async () => {
  const [sample] = await planSamples();
  const original = sample!.plans[0];
  for (const saved of [original, planForFile(original)]) {
    const imported = await parseDemoPlan(JSON.stringify(saved));
    expect(imported).toEqual(original);
    expect(imported).not.toBe(original);
  }
  const saved = { ...original, view: {}, insights: { items: [{ fix_sql: "untrusted text" }] } };
  const imported = await parseDemoPlan(JSON.stringify(saved));
  expect(imported).not.toHaveProperty("view");
  const file = planForFile(imported!);
  expect(file.insights).toEqual({ scan_context: true, items: [], note: null });
  expect(JSON.stringify(file)).not.toContain("untrusted text");
  const changed = { ...saved, root: { ...saved.root, op: "Different operator" } };
  expect(await parseDemoPlan(JSON.stringify(changed))).not.toHaveProperty("view");
});

test("resaving a captured scan in the demo cannot restore previously withheld SQL", async () => {
  const report = fromRust<Report>(yugabyte);
  const plans = report.snapshot.workload!.queries.map((query) => query.plan);
  const captured = plans.find((plan) => plan?.insights?.items.some((item) => item.rule === "scan-filter" && item.scan_context));
  expect(captured?.insights?.scan_context).toBe(true);
  const file = planForFile(captured!);
  expect(file.insights?.items.some((item) => item.rule === "scan-filter" && item.fix_sql === null)).toBe(true);
  const loaded = await parseDemoPlan(JSON.stringify(file));
  expect(loaded?.root).toEqual(captured!.root);
  expect(planForFile(loaded!).insights).toEqual({ scan_context: true, items: [], note: null });
});

test("malformed plans return no result and unregistered engines retain the normal refusal", async () => {
  for (const text of ["{", "null", "{}", JSON.stringify({ ...progressPlan(), root: null })]) {
    expect(await parseDemoPlan(text)).toBeNull();
  }
  await expect(parseDemoPlan(JSON.stringify({ ...progressPlan(), engine: "foreign" }))).rejects.toBeInstanceOf(UnsupportedEngineError);
});
