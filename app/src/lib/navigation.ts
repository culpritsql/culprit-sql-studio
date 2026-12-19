import type { ChangeRequest } from "../gen/ChangeRequest";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import { isArchiveWeb } from "./api";
import { admitEngine, can, engineFacts } from "./engines";
import { DEADLOCK_GRAPHS_TAB, type LiveTab, rememberLiveTab } from "./live-tabs";
import { askForPlanRead, retirePlanRead } from "./query-plan-reads";
import { type DetailTab, initialQueryPlanId, rememberQueryTab } from "./query-tabs";
import { queryLookup } from "./report-workload";
import { savedConnectionRouteKey } from "./saved-connection-route";
import {
  changeRequest, currentReport, getState, openArchive, scan, setState, showConnections, workspaceOf,
  type ArchiveMode, type EditorInput, type EditorRequest, type SchemaRequest, type State, type View,
} from "./store";

/** A connection retained behind an archive is not the target of an action. */
export function connectionTarget(state: State): ConnectionInfo | null {
  if (isArchiveWeb() || workspaceOf(state).kind !== "connection") return null;
  return state.connections.find((row) => row.name === state.active) ?? null;
}

function reportTarget(state = getState()) {
  const report = currentReport(state);
  return report && connectionTarget(state)?.name === report.snapshot.connection ? report : null;
}

/** Palette entries and keyboard shortcuts share the same host and workspace rules. */
export function canOpenView(view: View, connection: ConnectionInfo | null): boolean {
  if (view === "plans" || view === "archives") return true;
  if (isArchiveWeb()) return false;
  if (view === "connections") return true;
  return !!connection && (view !== "live" || can(connection.engine, "sessions"));
}

export function openView(view: View): void {
  if (!canOpenView(view, connectionTarget(getState()))) return;
  if (view === "archives") openArchive(null);
  else if (view === "connections") showConnections();
  else setState({ view, palette: false });
}

export function canOpenDeadlocks(connection: ConnectionInfo | null): boolean {
  return !!connection && canOpenView("live", connection) && engineFacts(connection.engine).abilities.deadlocks;
}

/** Selecting a tab updates an already open Live view as well as the next visit. */
export function openLive(tab: LiveTab): void {
  const target = connectionTarget(getState());
  const available = tab === DEADLOCK_GRAPHS_TAB ? canOpenDeadlocks(target) : canOpenView("live", target);
  if (!available) return;
  rememberLiveTab(tab);
  setState({ view: "live", liveTab: tab, palette: false });
}

export function openDeadlockGraphs(): void {
  openLive(DEADLOCK_GRAPHS_TAB);
}

export function openArchiveMode(archiveMode: ArchiveMode): void {
  setState({ view: "archives", archiveMode, palette: false });
}

export function setPalette(palette: boolean): void {
  if (getState().palette !== palette) setState({ palette });
}

export function dismissOverlays(): void {
  setState({ toast: null, palette: false });
}

export function rescanCurrent(): void {
  const target = connectionTarget(getState());
  if (!target) return;
  setPalette(false);
  void scan(target.name);
}

/** A specific finding replaces any open comparison. Keep the last query selected. */
export function openFinding(id: string | null): void {
  if (!id || !reportTarget()?.findings.some((finding) => finding.id === id)) return;
  setState({ view: "overview", finding: id, changes: null, palette: false });
}

export function showFindings(): void {
  if (reportTarget()) setState({ view: "overview", changes: null, palette: false });
}

export function openQuery(id: string, tab?: DetailTab | "history"): boolean {
  const report = reportTarget();
  if (!report) return false;
  const query = queryLookup(report.snapshot.workload?.queries)(id);
  if (!query) return false;
  if (tab) {
    retirePlanRead();
    rememberQueryTab(tab);
  }
  setState({ view: "queries", query: id, palette: false });
  // The transition retires the previous one-use request. History selects a tab without starting a plan read.
  if (tab === "plan") askForPlanRead([report.snapshot.connection, report.snapshot.id, id, initialQueryPlanId(query), "plan"]);
  return true;
}

/** The shortcut belongs to navigation so it also works while a report screen is loading. */
export function canComparePeriods(state: State): boolean {
  if (state.view !== "dashboard" && (state.view !== "overview" || state.changes)) return false;
  const report = reportTarget(state);
  return !!report && !!admitEngine(report.snapshot.server.engine)?.abilities.periods;
}

export function openChanges(fields: Partial<ChangeRequest> = {}): void {
  if (reportTarget()) setState({ view: "overview", changes: changeRequest(fields), palette: false });
}

export function closeChanges(): void {
  setState({ changes: null });
}

export function compareSince(at: number): void {
  openChanges({ since: new Date(at).toISOString() });
}

export function compareRange({ from, to }: { from: number; to?: number }): void {
  if (to == null) compareSince(from);
  else openChanges({ recent_start: new Date(from).toISOString(), recent_end: new Date(to).toISOString() });
}

export function openEditor(input: EditorInput): void {
  const connection = connectionTarget(getState());
  if (!connection) return;
  setState({ view: "editor", editorRequest: { ...input, owner: savedConnectionRouteKey(connection) }, palette: false });
}

/** Only the last request may be consumed. A route change retires even an unclaimed saved-query run. */
export function takeEditorRequest(request: EditorRequest, connection: ConnectionInfo): boolean {
  const state = getState();
  if (state.view !== "editor" || state.editorRequest !== request) return false;
  const owner = connectionTarget(state);
  setState({ editorRequest: null });
  return !!owner && request.owner === savedConnectionRouteKey(owner) && request.owner === savedConnectionRouteKey(connection);
}

export function openSchema(schemaRequest: SchemaRequest): void {
  if (connectionTarget(getState())) setState({ view: "schema", schemaRequest, palette: false });
}

export function takeSchemaRequest(request: SchemaRequest): boolean {
  const state = getState();
  if (state.view !== "schema" || state.schemaRequest !== request || !reportTarget()) return false;
  setState({ schemaRequest: null });
  return true;
}
