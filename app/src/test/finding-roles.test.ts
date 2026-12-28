import { expect, test } from "bun:test";
import { join } from "node:path";
import type { Finding } from "../gen/Finding";
import type { Report } from "../gen/Report";
import { regressedQueryIds } from "../lib/findings";
import { aboutThePlan } from "../lib/plan-format";
import { isIndexAddition, isIndexCleanup } from "../lib/schema-model";
import { fromRust, partial } from "./fixtures";

test("the Queries regression mark follows the refinement role across all linked queries", () => {
  const findings = [
    partial<Finding>({ check: "plugin.runtime-change", facts: { refine_role: "regression" }, queries: [{ id: "q1" }, { id: "q2" }] }),
    partial<Finding>({ check: "plugin.historical-change", facts: { refine_role: "regression" }, inactive: true, queries: [{ id: "q1" }, { id: "q5" }] }),
    partial<Finding>({ check: "regression", queries: [{ id: "q3" }] }),
    partial<Finding>({ check: "plugin.plan-change", facts: { refine_role: "plan-regression" }, queries: [{ id: "q4" }] }),
  ];
  expect([...regressedQueryIds(findings)]).toEqual(["q1", "q2", "q5"]);
});

test("advisor counts use advice roles even with no executable fix", () => {
  const addition = partial<Finding>({
    check: "plugin.index-opportunity", facts: { index_advice: "add" }, subject: { kind: "table" }, fix: { sql: null },
  });
  const cleanup = partial<Finding>({
    check: "plugin.index-overlap", facts: { index_advice: "cleanup" }, subject: { kind: "index" }, fix: { sql: null },
  });
  expect(isIndexAddition(addition)).toBe(true);
  expect(isIndexCleanup(addition)).toBe(false);
  expect(isIndexCleanup(cleanup)).toBe(true);
  expect(isIndexAddition(cleanup)).toBe(false);
  expect(isIndexAddition({ ...addition, subject: { kind: "database", name: "sales" } })).toBe(false);
  expect(isIndexAddition(partial<Finding>({
    check: "missing-index", facts: { refine_role: "missing-index", fix_kind: "create-index" }, subject: { kind: "table" },
  }))).toBe(false);
  expect(isIndexCleanup(partial<Finding>({ check: "duplicate-index", facts: { fix_kind: "drop-index" } }))).toBe(false);
});

test("automatic finding plan focus follows the finding's explicit flag", () => {
  expect(aboutThePlan(partial<Finding>({ check: "plugin.plan-focus", facts: { focuses_plan_view: true } }))).toBe(true);
  expect(aboutThePlan(partial<Finding>({ check: "filtered-scan", facts: { focuses_plan_view: false } }))).toBe(false);
  expect(aboutThePlan(partial<Finding>({ check: "filtered-scan" }))).toBe(false);
});

test("saved demo reports retain their query marks, advisor counts and automatic plan focus", async () => {
  const root = join(import.meta.dir, "../../../fixtures/demo");
  const paths = [...new Bun.Glob("**/*.report.json").scanSync({ cwd: root })].sort();
  const additionChecks = new Set(["missing-index", "filtered-scan", "unindexed-fk"]);
  const cleanupChecks = new Set(["duplicate-index", "unused-index", "overlapping-index"]);
  const focusChecks = new Set([
    "heavy-query",
    "regression",
    "plan-regression",
    "parameter-sensitive",
    "plan-warnings",
    "memory-grant",
    "missing-index",
    "filtered-scan",
    "scan-heavy",
    "missing-histogram",
    "tuning-advice",
  ]);
  let additions = 0;
  let regressions = 0;
  let focused = 0;
  let cleanups = 0;
  for (const path of paths) {
    const report = fromRust<Report>(await Bun.file(join(root, path)).json());
    const regressionsBefore = new Set(report.findings
      .filter((finding) => finding.check === "regression")
      .flatMap((finding) => finding.queries.map((query) => query.id)));
    const additionsBefore = report.findings.filter((finding) =>
      finding.subject.kind === "table" && additionChecks.has(finding.check));
    const cleanupsBefore = report.findings.filter((finding) => cleanupChecks.has(finding.check));
    expect(regressedQueryIds(report.findings), path).toEqual(regressionsBefore);
    expect(report.findings.filter(isIndexAddition).map((finding) => finding.id), path)
      .toEqual(additionsBefore.map((finding) => finding.id));
    expect(report.findings.filter(isIndexCleanup).map((finding) => finding.id), path)
      .toEqual(cleanupsBefore.map((finding) => finding.id));
    regressions += regressionsBefore.size;
    additions += additionsBefore.length;
    cleanups += cleanupsBefore.length;
    for (const finding of report.findings) {
      const plan = finding.queries
        .map((ref) => report.snapshot.workload?.queries.find((query) => query.id === ref.id)?.plan)
        .find((candidate) => candidate != null);
      if (!plan) continue;
      const focusBefore = focusChecks.has(finding.check);
      expect(aboutThePlan(finding), `${path}: ${finding.id}`).toBe(focusBefore);
      if (focusBefore) focused++;
    }
  }
  expect(regressions).toBeGreaterThan(0);
  expect(additions).toBeGreaterThan(0);
  expect(cleanups).toBeGreaterThan(0);
  expect(focused).toBeGreaterThan(0);
});
