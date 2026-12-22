import { useMemo, useSyncExternalStore } from "react";
import type { ChangeRequest } from "../gen/ChangeRequest";
import type { Cloud } from "../gen/Cloud";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { NativeIdentity } from "../gen/NativeIdentity";
import type { Report } from "../gen/Report";
import type { RuntimePopulationCatalog } from "../gen/RuntimePopulationCatalog";
import type { SavedQuery } from "../gen/SavedQuery";
import type { ScanRecoveryRoute } from "../gen/ScanRecoveryRoute";
import type { WarehouseConnectionInfo } from "../gen/WarehouseConnectionInfo";
import type { WarehouseConnectionRef } from "../gen/WarehouseConnectionRef";
import { api, errorMessage, hostApi, isArchiveWeb, type ApiError } from "./api";
import { type Dismissals, dismissalScope, dismissedFindings, loadDismissals, toggleDismissal } from "./dismissals";
import { removeEditorTabs } from "./editor-tabs";
import { displayedConnection, ReportRequests, retainReportState, type ReportState, type ScanErrorDisplay, withConnectionName } from "./report-requests";
import { type LiveTab, rememberedLiveTab } from "./live-tabs";
import { LatestRequest } from "./requests";
import { retirePlanRead } from "./query-plan-reads";
import { t } from "./i18n";
import { admitEngine, unsupportedEngineMessage } from "./engines";
import { samePopulation, type ReportSelection } from "./report-selection";
import {
  DEFAULT_WINDOW, forgetReportPreferences, rememberedPopulation, rememberedWindow, rememberLast, rememberReportView, type WindowMinutes,
} from "./report-preferences";
import { sameSsh } from "./ssh";
import { sameSavedTarget, type SavedConnectionTarget } from "./saved-target";
export type { ReportState } from "./report-requests";

/** `dashboard` is where a connection opens; `overview` is the ranked findings list (titled "Findings"). `archives` is
 * the archive workspace: the open `archive`, or the list of saved ones when none is open. */
export type View = "dashboard" | "overview" | "queries" | "live" | "schema" | "editor" | "plans" | "connections" | "archives";

/** How an open archive is browsed: its databases' triage, or the raw published observations. */
export type ArchiveMode = "fleet" | "publications";

/** The visible form belongs to the Connections home. Its fields stay local to the form. */
export type ConnectionsPanel = "new" | "archive" | "import" | Cloud;

export type EditorInput =
  | { kind: "new" }
  | { kind: "draft"; sql: string }
  | { kind: "saved"; name: string; run: boolean };

export type EditorRequest = EditorInput & { owner: string };
export type SchemaRequest = { kind: "advisor" } | { kind: "table"; key: string };

export type State = {
  connections: ConnectionInfo[];
  connectionListFailure: ApiError | null;
  active: string | null;
  view: View;
  liveTab: LiveTab;
  report: ReportState;
  finding: string | null;
  query: string | null;
  /** "What changed" is open, comparing these periods. */
  changes: ChangeRequest | null;
  palette: boolean;
  toast: string | null;
  /** A one-use request for this saved connection and route. */
  editorRequest: EditorRequest | null;
  /** Saved queries, loaded on first use. */
  saved: SavedQuery[] | null;
  schemaRequest: SchemaRequest | null;
  dismissals: Dismissals;
  windowMinutes: WindowMinutes;
  workloadPopulation: NativeIdentity | null;
  populationCatalog: RuntimePopulationCatalog | null;
  /** The saved archive open as the workspace (see `workspaceOf`). The last connection stays in `active`, hidden,
   *  so choosing it again returns without a scan. */
  archive: WarehouseConnectionRef | null;
  archiveMode: ArchiveMode;
  /** Saved archives, for the sidebar and the switcher; null until read. */
  archives: WarehouseConnectionInfo[] | null;
  connectionsPanel: ConnectionsPanel | null;
};

/** A "What changed" request with only the given fields set; the rest fall back to the defaults. */
export function changeRequest(fields: Partial<ChangeRequest> = {}): ChangeRequest {
  return {
    since: null,
    recent_start: null,
    recent_end: null,
    baseline_start: null,
    baseline_end: null,
    recent_hours: null,
    min_executions: null,
    threshold: null,
    cloud: null,
    workload_population: displayedPopulation(getState()),
    ...fields,
  };
}

const emptySelection = { finding: null, query: null, changes: null, schemaRequest: null };
const emptyConnection = { ...emptySelection, editorRequest: null, workloadPopulation: null };

let state: State = {
  connections: [],
  connectionListFailure: null,
  active: null,
  view: isArchiveWeb() ? "archives" : "connections",
  liveTab: rememberedLiveTab(),
  report: { status: "none" },
  ...emptyConnection,
  palette: false,
  toast: null,
  saved: null,
  dismissals: loadDismissals(),
  windowMinutes: DEFAULT_WINDOW,
  populationCatalog: null,
  archive: null,
  archiveMode: isArchiveWeb() ? "fleet" : "publications",
  archives: null,
  connectionsPanel: null,
};

const listeners = new Set<() => void>();

export function getState(): State {
  return state;
}

let selectionRevision = 0;

/** Leaving and returning to the same screen still retires work started for the earlier selection. */
export function trackWorkspaceSelection(): () => boolean {
  const origin = selectionRevision;
  return () => selectionRevision === origin;
}

export function setState(patch: Partial<State> | ((s: State) => Partial<State>)): void {
  let next = typeof patch === "function" ? patch(state) : patch;
  if (next.connections && state.active && next.active === undefined) {
    const previous = state.connections.find((row) => row.name === state.active);
    const current = next.connections.find((row) => row.name === state.active);
    if (previous && (!current || !sameReportRoute(previous, current))) {
      // Retire pending work even when an SSH credential change keeps the same device preferences.
      next = { ...next, ...closedConnection(state) };
    }
  }
  if (next.connections) {
    const engine = next.connections.find((c) => c.name === (next.active === undefined ? state.active : next.active))?.engine;
    if (engine !== undefined && !admitEngine(engine)) next = { ...next, report: { status: "unsupported-engine", engine } };
  }
  if (next.report?.status === "unsupported-engine") {
    next = { ...next, active: null, ...emptyConnection };
  }
  const activeChanged = next.active !== undefined && next.active !== state.active;
  const scopeChanged = activeChanged
    || (next.windowMinutes !== undefined && next.windowMinutes !== state.windowMinutes)
    || (next.workloadPopulation !== undefined && !samePopulation(next.workloadPopulation, state.workloadPopulation));
  const viewChanged = next.view !== undefined && next.view !== state.view;
  // Navigation retires unclaimed effects, not the underlying report refresh or selection history.
  if (viewChanged) next = { palette: false, connectionsPanel: null, ...next };
  if (viewChanged || activeChanged) next = { editorRequest: null, ...next };
  if (viewChanged || scopeChanged) next = { schemaRequest: null, ...next };
  if (viewChanged || scopeChanged || next.connectionsPanel !== undefined) selectionRevision++;
  if (scopeChanged) reports.invalidate();
  else if (viewChanged) reports.retireDisplay();
  if (viewChanged
    || activeChanged
    || (next.query !== undefined && next.query !== state.query)
    || (next.report && (next.report.status !== "ready" || state.report.status !== "ready"
      || next.report.report.snapshot.id !== state.report.report.snapshot.id))) retirePlanRead();
  const catalog = next.report?.status === "ready"
    ? next.report.report.snapshot.runtime_populations ?? next.report.report.snapshot.workload?.population_catalog ?? null
    : activeChanged ? null : state.populationCatalog;
  state = { ...state, ...next, report: next.report ? retainReportState(next.report) : state.report, populationCatalog: catalog };
  listeners.forEach((l) => l());
}

export function useStore<T>(select: (s: State) => T): T {
  return useSyncExternalStore(
    (cb) => {
      listeners.add(cb);
      return () => listeners.delete(cb);
    },
    () => select(state),
    () => select(state),
  );
}

// Only the mounted app receives the presentation. The store holds just the plain report failure.
const scanFailureDisplays = new Set<(failure: ScanErrorDisplay | null) => void>();

export function onScanFailureDisplay(show: (failure: ScanErrorDisplay | null) => void): () => void {
  scanFailureDisplays.add(show);
  return () => { scanFailureDisplays.delete(show); };
}

const reports = new ReportRequests({ presentFailure: (failure) => {
  scanFailureDisplays.forEach((show) => show(failure));
}, client: api, read: getState, publish: (update) => {
  const { selection: adopted, ...next } = update;
  if (!adopted) { setState(next); return; }
  const owner = activeConnection();
  const { windowMinutes } = getState();
  if (!owner || owner.name !== adopted.name || windowMinutes !== adopted.windowMinutes) return;
  rememberReportView(owner, adopted.population, windowMinutes);
  setState({ ...next, workloadPopulation: adopted.population, query: null, changes: null });
}, collected: loadConnections });

export function invalidateReportRequests(): void {
  reports.invalidate();
}

function activeConnection(): ConnectionInfo | undefined {
  const { active, connections } = getState();
  return connections.find((row) => row.name === active);
}

function selection(name: string): ReportSelection {
  const { windowMinutes, workloadPopulation } = getState();
  return { name, windowMinutes, population: workloadPopulation };
}

function displayedPopulation(current: State): NativeIdentity | null {
  return current.report.status === "ready"
    ? current.report.report.snapshot.workload?.population ?? current.workloadPopulation : current.workloadPopulation;
}

/** Adopt the exact report returned by verification only while its original displayed report still owns the view. */
export async function showVerifiedReport(before: Report, afterId: string): Promise<void> {
  const current = getState();
  if (current.active !== before.snapshot.connection || currentReport(current) !== before) return;
  await reports.showVerified(selection(current.active), before.snapshot.id, afterId);
}
const connectionRequests = new LatestRequest();
const savedRequests = new LatestRequest();

let toastTimer: ReturnType<typeof setTimeout> | undefined;

/** Load (or reload) the saved queries into the store. */
export async function loadSaved(): Promise<SavedQuery[]> {
  const owns = savedRequests.start();
  try {
    const saved = await (await api()).savedQueries();
    if (owns()) setState({ saved });
    return saved;
  } catch {
    if (owns()) setState({ saved: getState().saved ?? [] });
    return getState().saved ?? [];
  }
}

export function toast(message: string): void {
  clearTimeout(toastTimer);
  setState({ toast: message });
  toastTimer = setTimeout(() => setState({ toast: null }), 1800);
}

export function notifyError(error: ApiError): void {
  toast(error.message);
}

export function recordConnectionSaves(saved: readonly ConnectionInfo[]): void {
  connectionRequests.invalidate();
  const connections = new Map(getState().connections.map((connection) => [connection.name, connection]));
  for (const connection of saved) connections.set(connection.name, connection);
  setState({ connections: [...connections.values()] });
}

/** Only the initiating target can receive a late save. */
function editingTarget(connection: ConnectionInfo, saved = connection): ConnectionInfo | undefined {
  const current = getState().connections.find((row) => row.name === connection.name);
  return current && saved.name === connection.name && sameConnectionTarget(current, connection) ? current : undefined;
}

/** Report ownership includes the complete SSH route. Device preferences omit the identity file. */
function sameReportRoute(a: ConnectionInfo, b: ConnectionInfo): boolean {
  return sameSavedTarget(a, b) && sameSsh(a.ssh, b.ssh);
}

export function recordSsh(connection: ConnectionInfo, saved: ConnectionInfo): void {
  const current = editingTarget(connection, saved);
  if (!current) return;
  recordConnectionSaves([{
    ...current, ssh: saved.ssh, preference_scope: saved.preference_scope, save_warning: saved.save_warning,
    last_report: sameReportRoute(current, saved) ? current.last_report : saved.last_report,
  }]);
}

/** Preserve newer scan metadata. A follow-up scan must still belong to the same target. */
export function showCommittedEdit(connection: ConnectionInfo, saved: ConnectionInfo, close?: () => void): boolean {
  const current = editingTarget(connection, saved);
  if (!current || !sameSavedTarget(current, saved)) return false;
  const sameRoute = sameReportRoute(current, saved);
  showCommittedSave([sameRoute ? { ...saved, last_report: current.last_report } : saved], close);
  return sameRoute;
}

/** A refresh can fail independently of an already committed save. */
export function showCommittedSave(saved: readonly ConnectionInfo[], close?: () => void): void {
  recordConnectionSaves(saved);
  close?.();
  if (getState().view !== "connections" && saved.some((row) => row.save_warning === "durability_unconfirmed")) {
    toast(t("engine.store.sync_unconfirmed"));
  }
  void loadConnections((error) => notifyError(errorMessage(error)));
}

function sameConnectionTarget(a: ConnectionInfo, b: ConnectionInfo): boolean {
  return sameReportRoute(a, b) && a.host === b.host && a.port === b.port && a.database === b.database
    && a.user === b.user && a.auth === b.auth;
}

/** A superseded read or a handled failure has no fresh list to authorize follow-up actions. */
export async function loadConnections(onRefreshFailure?: (error: unknown) => void): Promise<ConnectionInfo[] | null> {
  const owns = connectionRequests.start();
  let refreshed: ConnectionInfo[];
  try {
    refreshed = await (await api()).connections();
  } catch (error) {
    if (!owns()) return null;
    setState({ connectionListFailure: errorMessage(error) });
    if (!onRefreshFailure) throw error;
    if (owns()) onRefreshFailure(error);
    return null;
  }
  if (!owns()) return null;
  const warnedConnections = new Map(getState().connections.filter((row) => row.save_warning).map((row) => [row.name, row]));
  const connections = refreshed.map((row) => {
    const warned = warnedConnections.get(row.name);
    return warned && sameConnectionTarget(warned, row) ? { ...row, save_warning: warned.save_warning } : row;
  });
  setState({ connections, connectionListFailure: null });
  return connections;
}

function stillSaved(owner: ConnectionInfo): boolean {
  const current = getState().connections.find((row) => row.name === owner.name);
  return !!current && sameSavedTarget(owner, current);
}

export async function renameConnection(expected: ConnectionInfo, next: string): Promise<void> {
  if (!admitEngine(expected.engine)) throw { code: "unsupported", message: unsupportedEngineMessage(expected.engine), hint: null };
  const client = await api();
  if (!editingTarget(expected)) return;
  const saved = await client.renameConnection(expected, next);
  if (!stillSaved(expected)) return;
  recordConnectionRename(expected, saved);
  // A failed refresh must not turn a committed rename into a retry against the old alias.
  void loadConnections().catch(() => {});
}

/** Carry a report only when the saved row is the target that initiated the rename. */
export function recordConnectionRename(expected: ConnectionInfo, saved: ConnectionInfo): void {
  const current = getState();
  const old = expected.name;
  const previous = editingTarget(expected);
  if (!previous) return;
  const destination = current.connections.find((row) => row.name === saved.name);
  if (destination && !sameReportRoute(destination, expected)) return;
  connectionRequests.invalidate();
  const connections = current.connections
    .filter((row) => row.name !== saved.name || row.name === old)
    .map((row) => row.name === old ? saved : row);
  if (!sameReportRoute(previous, saved)) {
    // The returned row can keep the same preferences after a concurrent SSH key rotation.
    setState({ connections });
    return;
  }
  const active = current.active === old;
  const resume = active && (current.report.status === "loading" || (current.report.status === "ready" && current.report.scanning));
  setState({ connections, ...(active ? {
    active: saved.name,
    report: current.report.status === "ready"
      ? { ...current.report, report: withConnectionName(current.report.report, saved.name) }
      : current.report,
  } : {}) });
  if (resume) void reports.open(selection(saved.name), "refresh");
}

function closedConnection(state: State): Partial<State> {
  const view = workspaceOf(state).kind === "connection" && state.view !== "plans" ? "connections" : state.view;
  return { active: null, view, report: { status: "none" }, ...emptyConnection };
}

/** Retire only the confirmed endpoint. A concurrent rename keeps its tabs and preferences. */
export async function removeConnection(removed: ConnectionInfo): Promise<void> {
  const client = await api();
  if (!stillSaved(removed)) return;
  const { name } = removed;
  try {
    await client.removeConnection(removed);
  } catch (error) {
    if (!stillSaved(removed)) return;
    // A CLI removal can win this race. Reconcile before cleaning any local drafts.
    const saved = await loadConnections().catch(() => null);
    if (!saved || saved.some((row) => row.name === name || sameSavedTarget(row, removed))) throw error;
  }
  const current = getState().connections;
  if (current.some((row) => row.name !== name && sameSavedTarget(row, removed))) return;
  const tabError = removeEditorTabs(removed);
  if (tabError) toast(tabError);
  forgetReportPreferences(removed);
  if (!stillSaved(removed)) return;
  connectionRequests.invalidate();
  setState((s) => ({
    connections: s.connections.filter((row) => row.name !== name),
    ...(s.active === name ? closedConnection(s) : {}),
  }));
  void loadConnections().catch(() => {});
}

/** Open a connection: show its last report for the remembered window instantly, then refresh it in place. */
export async function openConnection(name: string, options: { rescan?: boolean } = {}): Promise<void> {
  if (isArchiveWeb()) return;
  const connection = getState().connections.find((c) => c.name === name);
  if (!connection) return;
  if (!admitEngine(connection.engine)) {
    setState({ view: "dashboard", archive: null, report: { status: "unsupported-engine", engine: connection.engine } });
    return;
  }
  const rescan = options.rescan ?? true;
  const workloadPopulation = rememberedPopulation(connection);
  const windowMinutes = rememberedWindow(connection, workloadPopulation);
  setState({ ...emptyConnection, active: name, archive: null, view: "dashboard", palette: false, report: { status: "loading" }, windowMinutes, workloadPopulation });
  rememberLast(connection);
  await reports.open(selection(name), rescan ? "refresh" : "open");
}

/** Switch the workload window (Query Store): cached report for that window if there is one, then a fresh scan. */
export async function setWindow(minutes: WindowMinutes): Promise<void> {
  const connection = activeConnection();
  if (!connection || minutes === getState().windowMinutes) return;
  const { name } = connection;
  rememberReportView(connection, getState().workloadPopulation, minutes);
  setState({ windowMinutes: minutes, report: { status: "loading" }, ...emptySelection });
  await reports.open(selection(name), "refresh", showsScanFailure(getState().view));
}

/** Choose one exact source population; automatic acquisition has already filled its independent saved cache. */
export async function setPopulation(name: string, population: NativeIdentity | null): Promise<void> {
  const current = getState();
  const connection = activeConnection();
  if (connection?.name !== name || samePopulation(current.workloadPopulation, population)) return;
  if (population !== null && !current.populationCatalog?.populations.some((entry) => samePopulation(entry.identity, population))) return;
  const windowMinutes = rememberedWindow(connection, population);
  rememberReportView(connection, population, windowMinutes);
  setState({ workloadPopulation: population, windowMinutes, report: { status: "loading" }, ...emptySelection });
  await reports.open(selection(name), "open", showsScanFailure(getState().view));
}

/** Read the open connection's report again, without scanning: reports are worded as they are read. */
export async function reread(): Promise<void> {
  const { active } = getState();
  if (active) await reports.open(selection(active), "reread");
}

function showsScanFailure(view: View): boolean {
  return view === "dashboard" || view === "overview" || view === "queries" || view === "schema";
}

/** Capture the scan's display owner when the user acts, including when a preflight must finish first. */
export function prepareScan(name: string, retry?: ScanRecoveryRoute): () => Promise<void> {
  if (isArchiveWeb()) return () => Promise.resolve();
  const current = trackWorkspaceSelection();
  const visible = showsScanFailure(getState().view);
  return reports.prepareScan(selection(name), () => visible && current(), retry);
}

/** Refresh only the current report session; a stale view cannot start work for a different connection. */
export function scan(name: string, retry?: ScanRecoveryRoute): Promise<void> {
  return prepareScan(name, retry)();
}

/** An attached report follows its saved target across rescans and alias changes. */
export function useDismissals(report: Report) {
  const scope = useStore((state) => {
    const owner = currentReport(state) === report ? state.connections.find((row) => row.name === state.active) : undefined;
    return dismissalScope(report, owner);
  });
  const dismissed = useStore((state) => dismissedFindings(state.dismissals, scope));
  const toggle = (id: string) => setState((state) => ({ dismissals: toggleDismissal(state.dismissals, scope, id) }));
  return { dismissed, toggle };
}

/**
 * What is open, for the sidebar's switcher, list and nav: a connection, an archive (`null`: the list of saved ones), or
 * nothing yet. An open archive wins over the connection kept behind it; Plans and the Connections home belong to
 * neither, so they leave the workspace as it was.
 */
export type Workspace =
  | { kind: "connection"; name: string }
  | { kind: "archive"; archive: WarehouseConnectionRef | null }
  | { kind: "none" };

export function workspaceOf(state: Pick<State, "view" | "active" | "archive">): Workspace {
  if (state.archive) return { kind: "archive", archive: state.archive };
  if (state.view === "archives" || isArchiveWeb()) return { kind: "archive", archive: null };
  return state.active ? { kind: "connection", name: state.active } : { kind: "none" };
}

/** The open workspace, re-derived only when one of its inputs changes. */
export function useWorkspace(): Workspace {
  const view = useStore((s) => s.view);
  const active = useStore((s) => s.active);
  const archive = useStore((s) => s.archive);
  return useMemo(() => workspaceOf({ view, active, archive }), [view, active, archive]);
}

/** Choose a connection from the sidebar or the switcher: the open one goes back to its dashboard without a scan. */
export function switchToConnection(name: string): void {
  if (isArchiveWeb()) return;
  if (name === getState().active) {
    setState({ view: "dashboard", archive: null, palette: false });
    return;
  }
  void openConnection(name);
}

/** Two references name the same saved archive revision. */
export function sameArchive(left: WarehouseConnectionRef | null | undefined, right: WarehouseConnectionRef | null | undefined): boolean {
  return left != null && right != null && left.name === right.name && left.revision === right.revision;
}

const archiveRequests = new LatestRequest();

/** Read the saved archives for the sidebar. A host that keeps none (or can't say) lists none; nothing is shown. */
export async function loadArchives(): Promise<void> {
  const owns = archiveRequests.start();
  try {
    const archives = await (await hostApi()).warehouseConnections();
    if (owns()) setState({ archives });
  } catch {
    if (owns()) setState((s) => ({ archives: s.archives ?? [] }));
  }
}

/** Publish the saved archives a view has just read, so the sidebar lists the same ones. */
export function recordArchives(archives: WarehouseConnectionInfo[]): void {
  archiveRequests.invalidate();
  setState({ archives });
}

/** Switch the workspace to a saved archive, exactly like choosing a connection; `null` lists the saved archives. */
export function openArchive(archive: WarehouseConnectionRef | null): void {
  setState({ view: "archives", archive, palette: false });
}

/** Choosing the current home again preserves a draft unless a different form was requested. */
export function showConnections(panel: ConnectionsPanel | null = state.connectionsPanel): void {
  if (isArchiveWeb()) return;
  setState({ view: "connections", connectionsPanel: panel, palette: false });
}

export function reselectConnection(): void {
  if (isArchiveWeb()) return;
  setState({ ...closedConnection(getState()), view: "connections", connectionsPanel: null, palette: false });
  void loadConnections().catch(() => {});
}

export function closeConnectionsPanel(panel: ConnectionsPanel): void {
  if (state.view === "connections" && state.connectionsPanel === panel) setState({ connectionsPanel: null });
}

/** The connection on screen, for a call that acts on it. Fails once `name` is no longer the open connection. */
export function shownConnection(name: string): SavedConnectionTarget {
  const target = displayedConnection(getState(), name);
  if (!target) throw new Error(t("ui.scan_recovery.route_changed"));
  return target;
}

export function currentReport(s: State): Report | null {
  return s.report.status === "ready" ? s.report.report : null;
}
