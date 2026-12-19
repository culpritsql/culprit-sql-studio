import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { QueryHistoryEmpty } from "../components/QueryHistoryEmpty";
import { WorkloadUnlock } from "../components/WorkloadUnlock";
import type { Report } from "../gen/Report";
import type { Tile } from "../gen/Tile";
import { fromRust, partial } from "../test/fixtures";
import { Queries } from "../views/Queries";
import demo from "../../../fixtures/demo/pg-demo.report.json";
import { GROUP_A, POPULATIONS } from "../test/populations";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import { openQuery } from "./navigation";
import { StatisticsTile } from "../views/dashboard/Tiles";
import { language, setLanguage, t } from "./i18n";
import { getState, setState } from "./store";
import { takePlanRead } from "./query-plan-reads";
import { queryHistoryEmptyState } from "./query-history";

function overview(): Report {
  return partial<Report>({
    snapshot: {
      connection: "shop", workload: null, scan_request: { window_minutes: 60 },
      runtime_populations: structuredClone(POPULATIONS), sources: [],
      server: { engine: "postgres", missing: [{
        capability: "statement-stats", reason: { text: "Native permission failure." },
        action: { sql: "CREATE EXTENSION pg_stat_statements;", detail: { text: "Explicit source instruction." } },
      }] },
    },
    summary: { no_workload: "This scan has no query history.", no_workload_capability: "statement-stats" },
  });
}

function inEnglish(check: () => void): void {
  const previous = language();
  setLanguage("en");
  try { check(); } finally { setLanguage(previous); }
}

test("available execution groups ask for a selection across history and unlock surfaces without feature repair", () => inEnglish(() => {
  const report = overview();
  const tile: Tile = {
    key: "statistics", title: "Statistics", status: "unavailable", takeaway: "No query history",
    detail: "Enable query statistics.", fix_sql: "CREATE EXTENSION pg_stat_statements;", metrics: [], items: [], next: null,
  };
  for (const element of [<QueryHistoryEmpty key="empty" report={report} />, <WorkloadUnlock key="unlock" report={report} />, <StatisticsTile key="tile" tile={tile} report={report} />]) {
    const html = renderToStaticMarkup(element);
    expect(html).toContain(t("ui.population_picker.required"));
    expect(html).not.toContain("No query history");
    expect(html).not.toContain("This scan has no query history");
    expect(html).not.toContain("CREATE EXTENSION");
    expect(html).not.toContain("Enable query statistics");
    expect(html).toContain("Native permission failure.");
  }
  expect(renderToStaticMarkup(<QueryHistoryEmpty report={report} />)).toContain(`<h3>${t("ui.population_picker.label")}</h3>`);
}));

test("a selection prompt keeps the exact source failure visible and escaped", () => inEnglish(() => {
  const report = overview();
  report.snapshot.sources = [
    { source: "unrelated-source", state: "unavailable", reason: { text: "Unrelated failure must stay separate." } },
    { source: POPULATIONS.source, state: "partial", reason: { text: "Native read failed <img onerror=alert(1)>" } },
  ];
  const html = renderToStaticMarkup(<QueryHistoryEmpty report={report} />);
  expect(html).toContain(t("ui.population_picker.required"));
  expect(html).toContain("Native read failed &lt;img");
  expect(html).not.toContain("<img");
  expect(html).not.toContain("Unrelated failure");
}));

test("explicit missing groups retain source failures and their existing explicit action", () => inEnglish(() => {
  const report = overview();
  if (!report.snapshot.scan_request) throw new Error("The fixture has explicit options");
  report.snapshot.scan_request.population = "explicit";
  report.snapshot.native_workload_selector = GROUP_A;
  report.summary.no_workload = "The selected group could not be read.";
  const html = renderToStaticMarkup(<QueryHistoryEmpty report={report} />);
  expect(html).toContain("The selected group could not be read.");
  expect(html).not.toContain(t("ui.population_picker.required"));
  const unlock = renderToStaticMarkup(<WorkloadUnlock report={report} />);
  expect(unlock).toContain("Native permission failure.");
  expect(unlock).toContain("CREATE EXTENSION pg_stat_statements;");
}));

test("a group requirement needs a populated partitioned catalog and never replaces an available workload", () => {
  for (const catalog of [undefined, { ...POPULATIONS, partitioned: false }, { ...POPULATIONS, requires_selection: false }, { ...POPULATIONS, populations: [] }]) {
    const report = overview();
    report.snapshot.runtime_populations = catalog;
    expect(queryHistoryEmptyState(report)?.kind).toBe("unavailable");
  }
  const report = overview();
  report.snapshot.workload = partial<NonNullable<Report["snapshot"]["workload"]>>({ population: GROUP_A });
  expect(queryHistoryEmptyState(report)).toBeNull();
  expect(renderToStaticMarkup(<QueryHistoryEmpty report={report} />)).toBe("");
});

test("dashboard navigation requests a plan only for a unique nonblank query in the active report", () => {
  const before = getState();
  const planned = { id: "q", plans: [], plan_id: "one", plan: {} };
  const unplanned = { id: "q", plans: [], plan: null };
  const blank = { id: " ", plans: [] };
  const unique = { id: "Q", plans: [], plan_id: "two" };
  try {
    for (const peers of [[planned, unplanned], [unplanned, planned]]) {
      const report = partial<Report>({ snapshot: { id: "r", connection: "shop", workload: { queries: [...peers, blank, unique] } } });
      setState({
        active: "shop", connections: [partial<ConnectionInfo>({ name: "shop", engine: "postgres", preference_scope: "shop" })],
        view: "dashboard", query: null, report: { status: "ready", report, scanning: false, scanError: null },
      });
      for (const id of ["q", " ", "unknown"]) {
        openQuery(id, "plan");
        expect(getState().view).toBe("dashboard");
        expect(getState().query).toBeNull();
        expect(takePlanRead(["shop", "r", id, "one", "plan"])).toBe(false);
      }
      openQuery("Q", "plan");
      expect(getState().view).toBe("queries");
      expect(getState().query).toBe("Q");
      expect(takePlanRead(["shop", "r", "Q", "two", "plan"])).toBe(true);
      expect(takePlanRead(["shop", "r", "Q", "two", "plan"])).toBe(false);
    }
  } finally {
    setState(before);
  }
});

test("the query list preserves ambiguous rows without selecting either plan or an unrelated fallback", () => {
  const before = getState();
  const report = fromRust<Report>(demo);
  const workload = report.snapshot.workload!;
  const source = workload.queries.find((query) => query.plan)!;
  const peer = { ...source, text: "select unplanned_peer", plan: null };
  const unrelated = { ...source, id: "unique" };
  try {
    setState({ query: source.id });
    for (const rows of [[source, peer], [peer, source]]) {
      workload.queries = [...rows, unrelated];
      const markup = renderToStaticMarkup(<Queries report={report} />);
      expect(markup).toContain(t("ui.queries.no_match"));
      expect(markup.match(/<tr aria-disabled="true"/g)).toHaveLength(2);
      expect(markup).not.toContain('class="row selected"');
    }
    setState({ query: unrelated.id });
    expect(renderToStaticMarkup(<Queries report={report} />)).toContain('class="row selected"');
  } finally {
    setState(before);
  }
});
