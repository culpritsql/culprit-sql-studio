import { afterEach, beforeEach, expect, test } from "bun:test";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { Report } from "../gen/Report";
import { partial } from "../test/fixtures";
import {
  canComparePeriods, canOpenDeadlocks, canOpenView, compareRange, connectionTarget, openChanges, openDeadlockGraphs, openEditor, openFinding, openLive, openQuery,
  openSchema, openView, rescanCurrent, setPalette, takeEditorRequest, takeSchemaRequest,
} from "./navigation";
import { queryLinks } from "./query-navigation";
import { takePlanRead } from "./query-plan-reads";
import { savedConnectionRouteKey } from "./saved-connection-route";
import { closeConnectionsPanel, getState, openArchive, setState, showConnections, switchToConnection, workspaceOf } from "./store";

const shop = partial<ConnectionInfo>({ name: "shop", host: "db", engine: "postgres", preference_scope: "first" });
const report = partial<Report>({
  snapshot: {
    id: "original", connection: shop.name, server: { engine: shop.engine },
    workload: { queries: [{ id: "q", plan_id: "one", plans: [] }, { id: "next", plans: [] }] },
  },
  findings: [{ id: "f" }, { id: "another" }],
});
const before = getState();

beforeEach(() => {
  setState({
    active: shop.name, connections: [shop], view: "dashboard", archive: null,
    report: { status: "ready", report, scanning: true, scanError: null },
  });
});
afterEach(() => setState(before));

test("sidebar and home share one form and a late close cannot dismiss another form or reopen Connections", () => {
  showConnections("new");
  showConnections();
  expect(getState().connectionsPanel).toBe("new");
  showConnections("aws");
  closeConnectionsPanel("new");
  expect(getState().connectionsPanel).toBe("aws");
  openView("plans");
  closeConnectionsPanel("aws");
  expect(getState()).toMatchObject({ view: "plans", connectionsPanel: null });
  showConnections();
  expect(getState().connectionsPanel).toBeNull();
});

test("Live tab navigation updates the current view and refuses unavailable destinations", () => {
  openLive("sessions");
  setPalette(true);
  openDeadlockGraphs();
  expect(getState()).toMatchObject({ view: "live", liveTab: "deadlock-graphs", palette: false });
  openLive("sessions");
  expect(getState().liveTab).toBe("sessions");
  const local = { ...shop, engine: "sqlite" } as const;
  expect(canOpenDeadlocks(local)).toBe(false);
  setState({ view: "dashboard", connections: [local], palette: true });
  const denied = getState();
  openDeadlockGraphs();
  openLive("sessions");
  expect(getState()).toBe(denied);
});

test("period comparison is offered only for the open report and never replaces an active comparison", () => {
  const state = getState();
  expect(canComparePeriods(state)).toBe(true);
  expect(canComparePeriods({ ...state, view: "overview" })).toBe(true);
  expect(canComparePeriods({ ...state, view: "queries" })).toBe(false);
  expect(canComparePeriods({ ...state, view: "archives" })).toBe(false);
  expect(canComparePeriods({ ...state, active: "other" })).toBe(false);
  expect(canComparePeriods({ ...state, report: { status: "none" } })).toBe(false);
  openChanges();
  expect(canComparePeriods(getState())).toBe(false);
});

test("opening a finding closes comparisons and the palette while view changes preserve the active scan", () => {
  const running = getState().report;
  compareRange({ from: 0, to: 1000 });
  expect(getState().changes?.recent_start).toBe("1970-01-01T00:00:00.000Z");
  setPalette(true);
  openFinding("f");
  expect(getState()).toMatchObject({ view: "overview", changes: null, palette: false, finding: "f" });
  openView("schema");
  openFinding("another");
  expect(getState().finding).toBe("another");
  openView("dashboard");
  openFinding("missing");
  expect(getState().view).toBe("dashboard");
  expect(getState().report).toBe(running);
});

test("query links, palette and keyboard share selection without losing report history", () => {
  openFinding("f");
  openChanges({ recent_hours: 6 });
  const comparison = getState().changes;
  let closed = 0;
  const links = queryLinks(report, () => { closed++; });
  expect(links("missing").disabled).toBe(true);
  setPalette(true);
  links("q").onClick?.();
  expect(closed).toBe(1);
  expect(getState()).toMatchObject({ view: "queries", query: "q", palette: false });
  openQuery("next");
  openView("overview");
  expect(getState().finding).toBe("f");
  expect(getState().changes).toBe(comparison);
  openView("queries");
  expect(getState().query).toBe("next");

  const newer = { ...report, snapshot: { ...report.snapshot, id: "later" } };
  setState({ report: { status: "ready", report: newer, scanning: false, scanError: null } });
  links("q").onClick?.();
  expect(closed).toBe(1);
  expect(getState().query).toBe("next");
});

test("history on the same query retires an unclaimed dashboard plan read", () => {
  openQuery("q", "plan");
  openQuery("q", "history");
  expect(takePlanRead(["shop", "original", "q", "one", "plan"])).toBe(false);
});

test("editor requests are mutually exclusive, latest-only and consumed once for the current route", () => {
  setPalette(true);
  openEditor({ kind: "saved", name: "weekly", run: true });
  const retired = getState().editorRequest!;
  openEditor({ kind: "draft", sql: "SELECT 1" });
  const draft = getState().editorRequest!;
  expect(draft).toEqual({ kind: "draft", sql: "SELECT 1", owner: savedConnectionRouteKey(shop) });
  expect(getState()).toMatchObject({ view: "editor", palette: false });
  expect(takeEditorRequest(retired, shop)).toBe(false);
  setState({ connections: [{ ...shop, display: "changed scan metadata" }] });
  expect(takeEditorRequest(draft, shop)).toBe(true);
  expect(takeEditorRequest(draft, shop)).toBe(false);
  openEditor({ kind: "new" });
  openView("plans");
  expect(getState().editorRequest).toBeNull();
});

test("a saved run cannot cross a route change or replacement under the same name", () => {
  for (const replacement of [{ ...shop, host: "other" }, { ...shop, preference_scope: "second" }]) {
    openEditor({ kind: "saved", name: "weekly", run: true });
    const requested = getState().editorRequest!;
    setState({ connections: [replacement] });
    expect(takeEditorRequest(requested, replacement)).toBe(false);
    expect(getState().editorRequest).toBeNull();
    setState({ active: shop.name, connections: [shop] });
  }
});

test("the advisor and a table compete for one schema request that expires after navigation", () => {
  openSchema({ kind: "advisor" });
  const first = getState().schemaRequest!;
  openSchema({ kind: "table", key: "public.orders" });
  const table = getState().schemaRequest!;
  expect(takeSchemaRequest(first)).toBe(false);
  expect(takeSchemaRequest(table)).toBe(true);
  expect(takeSchemaRequest(table)).toBe(false);
  openSchema({ kind: "advisor" });
  openView("queries");
  expect(getState().schemaRequest).toBeNull();
});

test("an archive workspace never targets the retained connection", () => {
  openArchive({ name: "warehouse", revision: "a" });
  const current = getState();
  openFinding("f");
  openQuery("q");
  openView("editor");
  rescanCurrent();
  expect(getState()).toBe(current);
  openView("plans");
  expect(getState().view).toBe("plans");
  expect(connectionTarget(getState())).toBeNull();
});

test("archive web offers only archive and plan navigation even with a retained connection", () => {
  expect(canOpenView("editor", shop)).toBe(true);
  const original = Object.getOwnPropertyDescriptor(globalThis, "document");
  const documentElement = { dataset: { culpritArchiveWeb: "true" } };
  Object.defineProperty(globalThis, "document", { value: { documentElement }, configurable: true });
  try {
    const current = getState();
    for (const view of ["dashboard", "overview", "queries", "live", "schema", "editor", "connections"] as const) {
      expect(canOpenView(view, shop)).toBe(false);
      openView(view);
    }
    openEditor({ kind: "saved", name: "weekly", run: true });
    showConnections("new");
    switchToConnection(shop.name);
    rescanCurrent();
    expect(getState()).toBe(current);
    openView("archives");
    expect(getState().view).toBe("archives");
    openView("plans");
    expect(getState().view).toBe("plans");
    expect(workspaceOf(getState())).toEqual({ kind: "archive", archive: null });
    expect(workspaceOf({ view: "plans", active: null, archive: null })).toEqual({ kind: "archive", archive: null });
  } finally {
    if (original) Object.defineProperty(globalThis, "document", original);
    else Reflect.deleteProperty(globalThis, "document");
  }
});
