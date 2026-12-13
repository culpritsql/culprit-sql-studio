import { expect, test } from "bun:test";
import { seventh, unknownEngine, withSeventhProfile } from "../test/seventh-engine";
import { adapterFor } from "./engine-adapters";
import { ENGINES } from "./engines";
import { t } from "./i18n";
import { looksLikePlan, planFileAccept } from "./plans";
import { workloadReadNote } from "./rates";

test("registered clipboard hints preserve native plan detection and the generated file choices", () => {
  for (const text of [
    "   <ShowPlanXML />",
    '[{"Plan": {"Node Type": "Seq Scan"}}]',
    '{"query_block": {}}',
    'Seq Scan (cost=0.00..1.07 rows=7 width=12)',
    'EXPLAIN: -> Table scan on orders (cost=0.4 rows=1)',
    'QUERY PLAN\n`--SCAN orders',
  ]) expect(looksLikePlan(text), text).toBe(true);
  expect(looksLikePlan("SELECT id FROM orders")).toBe(false);
  expect(planFileAccept()).toBe(".sqlplan,.json,.txt,.xml");
});

test("an adapter needs an admitted engine and cannot come from an inherited property", () => {
  const local = { [unknownEngine]: "unexpected", [seventh]: "configured" };
  expect(adapterFor(local, unknownEngine)).toBeUndefined();
  withSeventhProfile(() => {
    expect(adapterFor(local, seventh)).toBe("configured");
    expect(adapterFor(Object.create(local), seventh)).toBeUndefined();
  });
});

test("clipboard hints and workload notes follow the installed roster", () => {
  const roster = ENGINES.splice(0, ENGINES.length, unknownEngine, "postgres");
  try {
    expect(looksLikePlan('{"Plan": {}}')).toBe(true);
    expect(looksLikePlan("<ShowPlanXML />")).toBe(false);
    expect(workloadReadNote("statement-stats")).toBe(t("ui.workload_unlock.reads_only.pg_stat_statements"));
    expect(workloadReadNote("query-store")).toBeUndefined();
    expect(workloadReadNote(null)).toBeUndefined();
  } finally {
    ENGINES.splice(0, ENGINES.length, ...roster);
  }
  expect(workloadReadNote("query-store")).toBe(t("ui.workload_unlock.reads_only.query_store"));
  expect(workloadReadNote("plan-cache")).toBe(t("ui.workload_unlock.reads_only.plan_cache"));
  expect(workloadReadNote("slow-log")).toBe(t("ui.workload_unlock.reads_only.slow_log"));
  expect(workloadReadNote("performance-schema")).toBe(t("ui.workload_unlock.reads_only.performance_schema"));
});
