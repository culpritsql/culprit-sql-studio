import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import demo from "../../../fixtures/demo/pg-demo.report.json";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { Report } from "../gen/Report";
import type { Tile } from "../gen/Tile";
import { duration } from "../lib/format";
import { t } from "../lib/i18n";
import { fromRust, partial } from "../test/fixtures";
import { setState } from "../lib/store";
import Dashboard, { DbTimeTile } from "./Dashboard";
import Overview from "./Overview";
import Queries from "./Queries";
import { honest } from "../lib/rates";
import { Connections } from "./Connections";

test("Dashboard never borrows a previous model while selecting the current report", () => {
  const report = fromRust<Report>(demo);
  const connection = partial<ConnectionInfo>({ engine: report.snapshot.server.engine, name: report.snapshot.connection });
  const html = renderToStaticMarkup(<Dashboard connection={connection} report={report} />);
  expect(html).toContain('aria-busy="true"');
  expect(html).toContain(t("ui.dashboard_skeleton.loading"));
  expect(html).not.toContain('data-tile="now"');
});

test("Overview renders the report's takeaway as text and switches units only with a measured daily projection", () => {
  const report = fromRust<Report>(demo);
  const workload = report.snapshot.workload!;
  report.summary.takeaway = "<details>Retained observation</details>";
  const assessment = report.summary.workload_assessment!;
  assessment.per_day = null;
  workload.window_hours = 48;
  const total = renderToStaticMarkup(<Overview report={report} />);
  expect(total).toContain("&lt;details&gt;Retained observation&lt;/details&gt;");
  expect(total).toContain(duration(workload.total_time_ms));
  expect(total).not.toContain(t("ui.overview.db_time_per_day"));
  assessment.per_day = { time_ms: 12345, runs: 15 };
  const daily = renderToStaticMarkup(<Overview report={report} />);
  expect(daily).toContain(t("ui.overview.db_time_per_day"));
  expect(daily).toContain(duration(12345));
});

test("the charts on both pages flag the report's plan changes", () => {
  const report = fromRust<Report>(demo);
  report.summary.new_plans = [{ query: "1", plan: "77", at: "2026-10-11T09:00:00Z", share: 0.4 }];
  const tile = partial<Tile>({ key: "db-time", status: "info", title: "", takeaway: "", detail: null, metrics: [], items: [] });
  const flag = `<span>${t("ui.trends.plan", { id: "77" })}</span>`;
  expect(renderToStaticMarkup(<DbTimeTile tile={tile} report={report} />)).toContain(flag);
  // Findings keeps its chart folded until someone opens it.
  const storage = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  Object.defineProperty(globalThis, "localStorage", { configurable: true, value: { getItem: () => "open" } });
  try {
    expect(renderToStaticMarkup(<Overview report={report} />)).toContain(flag);
  } finally {
    if (storage) Object.defineProperty(globalThis, "localStorage", storage);
    else Reflect.deleteProperty(globalThis, "localStorage");
  }
});

test("Queries offers native sort controls and identifies the ordered column", () => {
  const report = fromRust<Report>(demo);
  const html = renderToStaticMarkup(<Queries report={report} />);
  expect(html.match(/aria-sort="descending"/g)).toHaveLength(1);
  // The sorted column is the one whose header button holds the label, and the runs header names its unit.
  expect(html).toMatch(new RegExp(`<th[^>]*aria-sort="descending"[^>]*><span class="queries-sort"><button type="button"><span>${t("ui.queries.col.share")}</span>`));
  expect(html).toContain(`<span>${honest(report).runsHeader}</span>`);
});

test("Connections offers setup choices without starting a discovery or import", () => {
  const html = renderToStaticMarkup(<Connections />);
  expect(html).toContain(t("ui.connections.first_run.new_title"));
  expect(html).toContain(t("ui.connections.first_run.import_title"));
  expect(html).not.toContain('aria-busy="true"');
});

test("Finding rows add only what their group, the chips and the impact bar don't already say", () => {
  const report = fromRust<Report>(demo);
  const html = renderToStaticMarkup(<Overview report={report} />);
  const metas = [...html.matchAll(/<span class="meta"[^>]*>(.*?)<\/span><\/button>/g)].map((m) => m[1]!);
  expect(metas.length).toBeGreaterThan(0);
  for (const meta of metas) {
    expect(meta).not.toContain(t("ui.overview.category.indexes"));
    expect(meta).not.toContain(t("ui.overview.category.queries"));
  }
  const subject = report.findings.find((f) => f.subject.kind !== "query")!;
  expect(metas.some((meta) => meta.includes(subject.subject.name))).toBe(true);
  // Information and history rows read one step quieter, never faded like a dismissed finding.
  const info = report.findings[0]!;
  report.findings = report.findings.map((f) => (f.id === info.id ? { ...f, actionability: "information" } : f));
  setState({ finding: info.id });
  const context = renderToStaticMarkup(<Overview report={report} />);
  expect(context).toContain('class="frow selected context"');
  expect(context).not.toContain("dismissed\"");
  setState({ finding: null });
});
