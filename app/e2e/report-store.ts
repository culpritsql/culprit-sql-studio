/** Playwright loads this module in the browser so fixture updates use the running demo's store. */
import type { Dashboard } from "../src/gen/Dashboard";
import type { EngineReport } from "../src/gen/EngineReport";
import type { JobsReport } from "../src/gen/JobsReport";
import type { NativeDetail } from "../src/gen/NativeDetail";
import type { Report } from "../src/gen/Report";
import type { ReportSection } from "../src/gen/ReportSection";
import type { SectionProvenance } from "../src/gen/SectionProvenance";
import type { SharedDetail } from "../src/gen/SharedDetail";
import type { WaitsReport } from "../src/gen/WaitsReport";
import { type Api, api } from "../src/lib/api";
import type { SavedConnectionTarget } from "../src/lib/saved-target";
import { shownConnection } from "../src/lib/store";
import { nativeSection, ownSection, removeDetail, sharedSection } from "../src/test/health-report";

export { changeRequest, getState, setState } from "../src/lib/store";
export { openEditor, openSchema, openView } from "../src/lib/navigation";
export { ownReport, sectionBody } from "../src/lib/report-sections";
export { statementGrants } from "../src/views/mssql/facts";
export { removeDetail };

export function fixtureProvenance(component: string): Report["provenance"] {
  return {
    analyzer: { component, version: null, revision: null },
    pipeline: { prepare: [], checks: [], refine: [] },
    extensions: [], origin: "prepared-report", collection: null, previous_analyzer: null, baselines: [],
  };
}

function scanOrigin({ snapshot }: Report): SectionProvenance {
  return {
    engine: snapshot.server.engine,
    scan_id: snapshot.id,
    database: snapshot.identity ?? null,
    taken_at: snapshot.taken_at,
  };
}

function serveScan(client: Api, dashboard: Dashboard, binding: string | null, waits: WaitsReport | null) {
  const { connection, report_id: id } = dashboard;
  if (!id) throw new Error("The fixture scan needs an identity");
  function requireSelection(name: string, selected: string) {
    if (name !== connection || selected !== id) throw new Error("Expected the displayed fixture scan");
  }
  client.dashboard = async (target, selected) => {
    requireSelection(target.name, selected);
    return [dashboard, binding];
  };
  client.waits = async (target, selected) => {
    requireSelection(target.name, selected);
    return waits;
  };
}

/** Reuse the demo's tile layout for native Health cases without borrowing another engine's data. */
export async function installHealthDashboard(source: SavedConnectionTarget, sourceId: string, snapshot: Report["snapshot"]) {
  const client = await api();
  const [layout] = await client.dashboard(source, sourceId);
  const { connection, server, id, environment, taken_at } = snapshot;
  serveScan(client, {
    connection, engine: server.engine, product: server.product, database: server.database, environment,
    report_id: id, taken_at, coverage: null, headline: "Health details", attention: [],
    tiles: layout.tiles.map(({ key, title }) => ({
      key, title, status: key === "health" ? "info" : "unavailable",
      takeaway: title, detail: null, metrics: [], items: [], fix_sql: null, next: null,
    })),
  }, null, null);
}

/** Reissue the fixture's unchanged dashboard and waits under the replacement scan's own identity. */
export async function setScanId(report: Report, id: string) {
  const { connection, id: previous } = report.snapshot;
  const target = shownConnection(connection);
  const client = await api();
  const [[dashboard, binding], waits] = await Promise.all([
    client.dashboard(target, previous), client.waits(target, previous),
  ]);
  if (dashboard.report_id !== previous || dashboard.connection !== connection) throw new Error("The dashboard belongs to another scan");
  serveScan(client, { ...dashboard, report_id: id }, binding, waits);
  report.snapshot.id = id;
  for (const section of report.sections) section.header.provenance.scan_id = id;
}

/** Mirror SectionSet replacement. Store one section per id, preserving siblings and their order. */
export function replaceSection(report: Report, section: ReportSection) {
  const replacement = { ...section, header: { ...section.header, provenance: scanOrigin(report) } };
  const existing = report.sections.findIndex((candidate) => candidate.header.id === section.header.id);
  report.sections = existing < 0
    ? [...report.sections, replacement]
    : report.sections.map((entry, index) => index === existing ? replacement : entry);
}

export function setNative(report: Report, detail: NativeDetail) {
  replaceSection(report, nativeSection(detail));
}

export function setOwn(report: Report, detail: EngineReport) {
  replaceSection(report, ownSection(detail));
}

export function setShared(report: Report, detail: SharedDetail) {
  replaceSection(report, sharedSection(detail));
}

export function copyDetail(report: Report, fixture: Report, kind: NativeDetail["kind"] | SharedDetail["kind"]) {
  const detail = fixture.sections.find((section) => (section.kind === "native" || section.kind === "shared") && section.detail.kind === kind);
  if (detail) replaceSection(report, detail);
  else removeDetail(report, kind);
}

/** The scan carries assessed Jobs rows for Health and independent execution history
 * for comparisons. The browser cases supply explicitly partial sources. */
export function setPartialJobs(report: Report, history: JobsReport) {
  setShared(report, { kind: "job_history", body: history });
  replaceSection(report, {
    kind: "jobs",
    header: {
      id: "jobs",
      title: { text: history.title },
      provenance: scanOrigin(report),
      status: "partial",
      observed_rows: history.observed_rows,
      sources: history.sources.map(({ source, state }) => ({ source, state })),
      unavailable_reasons: history.sources.flatMap(({ source, reason }) => reason ? [{ source, message: reason }] : []),
      limitations: history.limitations.map((text) => ({ text })),
    },
    rows: history.entries.map(({ row }) => row),
  });
}
