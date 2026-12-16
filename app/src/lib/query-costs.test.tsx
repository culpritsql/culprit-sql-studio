import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import demo from "../../../fixtures/demo/pg-demo.report.json";
import type { StatementMetric } from "../gen/StatementMetric";
import { assessFirstQuery } from "../test/statement-assessment";
import type { Report } from "../gen/Report";
import { QueryCostsPanel } from "../components/QueryCostsPanel";
import { RuntimeSpread } from "../components/RuntimeSpread";
import { ENGINES, engineLabel, statementMetrics } from "./engines";
import { t } from "./i18n";
import { fromRust, partial } from "../test/fixtures";

function check(ok: boolean, message: string) {
  if (!ok) throw new Error(message);
}

const profiles = ENGINES.map((engine) => ({ engine, product: engineLabel(engine) }));
profiles.push({ engine: "mysql", product: "MariaDB 11.8.9" });
test(`Query cost rendering follows shared statement metrics for all ${profiles.length} engine/product profiles`, () => {
  for (const { engine, product } of profiles) {
    const report = fromRust<Report>(demo);
    report.snapshot.server.engine = engine;
    report.snapshot.server.product = product;
    const query = report.snapshot.workload!.queries[0]!;
    const metrics = statementMetrics(engine);
    query.costs = {
      plan_ms: 50, plans: 10, failed: 1, aborted: null, aborted_mean_ms: null, warnings: null,
      top_error: null, jit_ms: null, jit_functions: null, log_bytes: null, log_share: null,
      log_full_pages: null, row_bytes: null, compile_history: null,
    };
    const unfinished = { kind: "unfinished", share: 0.1, timeout: false, all: false } as const;
    assessFirstQuery(report, [unfinished, { kind: "planning", share: 0.2, average_ms: 5, runs_per_plan: 1, each: true }]);
    const measured = renderToStaticMarkup(createElement(QueryCostsPanel, { report, query }));
    check(measured.includes(`>${t(metrics.planning_label)}</span>`), `${engine}: wrong planning terminology`);
    check(measured.includes("Query Store counts errors") === !!metrics.errors_note, `${engine}: another source's error note leaked`);
    if (engine === "yugabyte") {
      check(measured.includes(">Planning</span>") && !measured.includes("Compiling"), "YSQL plans are not SQL Server compilations");
      check(measured.includes("keeps no error count or lock time per statement"), "YSQL must explain its missing statement counters");
    }
    query.costs.plan_ms = null;
    report.snapshot.settings = metrics.planning_setting
      ? [{ name: metrics.planning_setting, value: "off", default_value: "off", scope: "session" }]
      : [];
    assessFirstQuery(report, metrics.planning_setting ? [unfinished, { kind: "planning-disabled" }] : [unfinished]);
    const disabled = renderToStaticMarkup(createElement(QueryCostsPanel, { report, query }));
    check(disabled.includes("track_planning is off") === !!metrics.planning_setting, `${engine}: wrong planning setting explanation`);
    report.snapshot.settings = [];
    assessFirstQuery(report, [unfinished]);
    const unknown = renderToStaticMarkup(createElement(QueryCostsPanel, { report, query }));
    check(!unknown.includes("track_planning is off"), `${engine}: missing evidence was reported as an off setting`);
    query.text = "UPDATE public.orders SET status = 'paid'";
    query.costs.log_bytes = 102400;
    query.waits = [{ category: "Lock", wait_type: null, mechanism: null, wait_ms: 1000, tasks: null }];
    const observed: StatementMetric[] = [{ kind: "log", bytes_per_run: 1024, bytes_per_row: null, row_takeaway: false }];
    if (metrics.lock_time) observed.push({ kind: "lock", share: 0.5, per_run_ms: 100 });
    assessFirstQuery(report, observed);
    const io = renderToStaticMarkup(createElement(QueryCostsPanel, { report, query }));
    check(io.includes(`>${t(metrics.log_label)}</span>`), `${product}: wrong log terminology`);
    check(io.includes(">Lock waits</span>") === metrics.lock_time, `${product}: another source's lock timing leaked`);
    if (product.startsWith("MariaDB")) {
      check(io.includes("MariaDB keeps no planning time or redo bytes"), "MariaDB was described as MySQL");
    }
  }
});

test("query costs use the assessed statement and lead, even when raw data or a finding name suggests another one", () => {
  const report = fromRust<Report>(demo);
  const query = report.snapshot.workload!.queries[0]!;
  query.costs = partial<NonNullable<typeof query.costs>>({ failed: 1, log_share: 0.2, jit_ms: 200 });
  query.total_time_ms = 200;
  const render = () => renderToStaticMarkup(createElement(QueryCostsPanel, { report, query }));
  const details: StatementMetric[] = [
    { kind: "unfinished", share: 0.1, timeout: false, all: false },
    { kind: "planning", share: 0.6, average_ms: null, runs_per_plan: null, each: false },
    { kind: "jit", share: 0.1, per_run_ms: 500, dominates: false },
    { kind: "lock", share: 0.7, per_run_ms: 100 },
    { kind: "log", bytes_per_run: 10, bytes_per_row: null, row_takeaway: false },
    { kind: "result", rows_per_run: 10, bytes_per_run: null },
  ];
  for (const [lead, metric] of details.entries()) {
    assessFirstQuery(report, details, lead, "watch");
    const rendered = render();
    expect(rendered, metric.kind).toContain('class="beyond-lead watch"');
    expect(rendered, metric.kind).not.toContain(t("ui.beyond_time.recorded_costs"));
    expect(rendered, metric.kind).not.toMatch(/NaN|Infinity/);
  }
  report.findings = [partial<Report["findings"][number]>({
    check: "lock-time", severity: "high", actionability: "needs-attention", queries: [{ id: query.id }],
  })];
  assessFirstQuery(report, details);
  expect(render()).toContain('class="beyond-lead info"');
  expect(render()).toContain(t("ui.beyond_time.recorded_costs"));
  assessFirstQuery(report, details, 0);
  const other = report.snapshot.workload!.queries[1]!;
  const otherPanel = renderToStaticMarkup(createElement(QueryCostsPanel, { report, query: other }));
  expect(otherPanel).not.toContain('class="beyond-lead bad"');
});

test("partial evidence never gains a log share or a made-up number of plans", () => {
  const report = fromRust<Report>(demo);
  const query = report.snapshot.workload!.queries[0]!;
  query.costs = null;
  assessFirstQuery(report, [
    { kind: "log", bytes_per_run: 200, bytes_per_row: null, row_takeaway: false },
    { kind: "planning", share: 0.8, average_ms: null, runs_per_plan: null, each: false },
  ], 0);
  const panel = renderToStaticMarkup(createElement(QueryCostsPanel, { report, query }));
  expect(panel).toContain(t("ui.beyond_time.recorded_costs"));
  expect(panel).not.toMatch(/writes 0%|every run|NaN|Infinity/);
});

test("MySQL and MariaDB runtime coverage follows collected data and preserves the source's scope", () => {
  for (const product of ["MySQL 5.7.44", "MySQL 8.0.36", "MariaDB 10.5.29", "MariaDB 11.8.9"]) {
    const report = fromRust<Report>(demo);
    const query = report.snapshot.workload!.queries[0]!;
    query.plans = [];
    query.spread = null;
    query.mean_time_ms = 10;
    query.max_time_ms = 100;
    const props = { query, engine: "mysql" as const, product, windowed: false, kind: "performance-schema" as const };
    const absent = renderToStaticMarkup(createElement(RuntimeSpread, props));
    check(absent.includes("scan includes no run-time histogram"), `${product}: missing histogram was attributed to the server version`);
    check(absent.includes(product.startsWith("MariaDB") ? "MariaDB" : "MySQL"), `${product}: wrong product label`);
    const ms = (value: number) => ({ unit: "milliseconds" as const, value });
    query.spread = { min_ms: 1, lock_ms: null, distributions: [{
      source: "native.histogram", origin: "native-histogram", population: { kind: "native-counters", sample_count: "100" },
      p50: { kind: "histogram-upper-bound", lower: ms(1), upper: ms(10) },
      p95: { kind: "histogram-upper-bound", lower: ms(10), upper: ms(50) },
      p99: { kind: "histogram-upper-bound", lower: ms(50), upper: ms(90) },
      histogram: [[1, 10, 50], [10, 50, 45], [50, 90, 4], [90, 100, 1]].map(([lower,upper,count]) => ({ lower: ms(lower!), upper: ms(upper!), samples: String(count) })),
      issue: null,
    }] };
    const measured = renderToStaticMarkup(createElement(RuntimeSpread, props));
    check(measured.includes(t("ui.runtime_spread.origin.histogram")), `${product}: collected histogram was ignored`);
    const sourceKindOnly = renderToStaticMarkup(createElement(RuntimeSpread, { ...props, kind: "slow-log" }));
    check(sourceKindOnly.includes(t("ui.runtime_spread.origin.histogram")) && !sourceKindOnly.includes("retained logged runs"), `${product}: workload kind relabeled an independent native population`);
    query.spread.distributions = [{
      ...query.spread.distributions[0]!, source: "mysql.slow_log", origin: "captured-runs", population: { kind: "captured-samples", sample_count: "100" },
      p50: { kind: "sample-value", value: ms(10) }, p95: { kind: "sample-value", value: ms(50) }, p99: { kind: "sample-value", value: ms(90) },
    }];
    const logged = renderToStaticMarkup(createElement(RuntimeSpread, { ...props, kind: "slow-log" }));
    check(logged.includes("retained logged runs"), `${product}: retained-run scope was lost`);
    check(logged.includes("may omit other executions"), `${product}: incomplete logging coverage was lost`);
    check(!logged.includes("only runs slower than long_query_time"), `${product}: current threshold became a historical guarantee`);
  }
});
