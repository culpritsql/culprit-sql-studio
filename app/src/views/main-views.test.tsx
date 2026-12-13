import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import demo from "../../../fixtures/demo/pg-demo.report.json";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { Report } from "../gen/Report";
import { duration } from "../lib/format";
import { t } from "../lib/i18n";
import { fromRust, partial } from "../test/fixtures";
import Dashboard from "./Dashboard";
import { Overview } from "./Overview";
import { Queries } from "./Queries";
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
  delete report.summary.workload_assessment;
  workload.window_hours = 48;
  const total = renderToStaticMarkup(<Overview report={report} />);
  expect(total).toContain("&lt;details&gt;Retained observation&lt;/details&gt;");
  expect(total).toContain(duration(workload.total_time_ms));
  expect(total).not.toContain(t("ui.overview.db_time_per_day"));
  report.summary.workload_assessment = { per_day: { time_ms: 12345, runs: 15 }, statements: [] };
  const daily = renderToStaticMarkup(<Overview report={report} />);
  expect(daily).toContain(t("ui.overview.db_time_per_day"));
  expect(daily).toContain(duration(12345));
});

test("Queries offers native sort controls and identifies the ordered column", () => {
  const report = fromRust<Report>(demo);
  const html = renderToStaticMarkup(<Queries report={report} />);
  expect(html.match(/aria-sort="descending"/g)).toHaveLength(1);
  expect(html).toContain(`<button type="button">${t("ui.queries.col.share")}</button>`);
  expect(html).toContain(`>${t("ui.queries.col.runs")}</button>`);
});

test("Connections offers setup choices without starting a discovery or import", () => {
  const html = renderToStaticMarkup(<Connections />);
  expect(html).toContain(t("ui.connections.first_run.new_title"));
  expect(html).toContain(t("ui.connections.first_run.import_title"));
  expect(html).not.toContain('aria-busy="true"');
});
