import { afterEach, beforeEach, expect, test } from "bun:test";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { Report } from "../gen/Report";
import { partial } from "../test/fixtures";
import { api } from "./api";
import { desktopApprovals } from "./api/approvals";
import { desktopConnections } from "./api/connections";
import { desktopFiles } from "./api/files";
import type { Invoke } from "./owned-requests";
import { connectionDraftKey, savedConnectionTarget } from "./saved-target";
import { DEFAULT_WINDOW, forgetReportPreferences, lastConnection, rememberedPopulation, rememberedWindow, rememberLast, rememberReportView } from "./report-preferences";
import { DemoSshTargets } from "./demo-ssh";
import { dismissalScope } from "./dismissals";
import { EditorTabStorage, editorScope } from "./editor-tabs";
import { startWorkspace } from "./workspace-startup";
import { closeConnectionsPanel, getState, currentReport, loadConnections, openArchive, prepareScan, recordConnectionRename, recordSsh, removeConnection, renameConnection, reread, setState, showCommittedEdit, showConnections } from "./store";

const shop = partial<ConnectionInfo>({
  name: "shop", host: "db", engine: "postgres", preference_scope: "first",
  ssh: { destination: "jump", port: 22, identity_file: "a" },
});
const report = partial<Report>({ snapshot: { id: "original", connection: shop.name, server: { engine: shop.engine } } });
const before = getState();
const storage = Object.getOwnPropertyDescriptor(globalThis, "localStorage");

beforeEach(() => {
  const values = new Map<string, string>();
  Object.defineProperty(globalThis, "localStorage", {
    configurable: true,
    value: {
      get length() { return values.size; },
      key: (i: number) => [...values.keys()][i] ?? null,
      getItem: (key: string) => values.get(key) ?? null,
      setItem: (key: string, value: string) => values.set(key, value),
      removeItem: (key: string) => values.delete(key),
    },
  });
  setState({
    active: shop.name, connections: [shop], view: "dashboard", archive: null, finding: "selected",
    report: { status: "ready", report, scanning: false, scanError: null },
  });
});

afterEach(() => {
  setState(before);
  if (storage) Object.defineProperty(globalThis, "localStorage", storage);
  else Reflect.deleteProperty(globalThis, "localStorage");
});

test("committing an SSH destination or port change retires the open report and its pending editor request", () => {
  const targets = new DemoSshTargets();
  const next = targets.update(shop, { ...shop.ssh!, destination: "different" });
  setState({ editorRequest: { kind: "new", owner: "previous" } });
  recordSsh(shop, next);
  expect(getState()).toMatchObject({
    active: null, editorRequest: null, finding: null, view: "connections", report: { status: "none" },
    connections: [next],
  });
  expect(dismissalScope(report, next)).not.toBe(dismissalScope(report, shop));
  expect(editorScope(next)).not.toBe(editorScope(shop));
  const port = targets.update(next, { ...next.ssh!, port: 2222 });
  expect(editorScope(port)).not.toBe(editorScope(next));
  const back = targets.update(port, shop.ssh!);
  expect(editorScope(back)).toBe(editorScope(shop));
  expect(dismissalScope(report, back)).toBe(dismissalScope(report, shop));
});

test("an SSH identity change retires report actions, honors the saved card and keeps device preferences", () => {
  const targets = new DemoSshTargets();
  const latest = partial<ConnectionInfo>({ ...shop, agent_access: "off", last_report: { id: "fresh" } });
  const originalScan = targets.capture(latest);
  const next = targets.update(latest, { ...shop.ssh!, identity_file: "new-key" });
  expect(next.last_report).toBeNull();
  setState({ connections: [latest], editorRequest: { kind: "new", owner: "previous" }, query: "selected" });
  recordSsh(shop, { ...next, agent_access: "stats", save_warning: "durability_unconfirmed" });
  expect(getState().connections).toEqual([{ ...next, save_warning: "durability_unconfirmed" }]);
  expect(getState()).toMatchObject({
    active: null, view: "connections", report: { status: "none" }, finding: null, query: null, editorRequest: null,
  });
  expect(editorScope(next)).toBe(editorScope(shop));
  expect(dismissalScope(report, next)).toBe(dismissalScope(report, shop));
  const restored = targets.update(next, shop.ssh!);
  expect(originalScan()).toBe(false);
  recordSsh(next, restored);
  expect(getState().connections[0]?.last_report).toEqual(latest.last_report);
});

test("a refreshed SSH identity retires a delayed report, pending scan and save on the original key", async () => {
  const client = await api();
  const original = { latestReport: client.latestReport, scan: client.scan };
  const requested = Promise.withResolvers<void>();
  const reply = Promise.withResolvers<Report>();
  let scans = 0;
  try {
    client.latestReport = async () => { requested.resolve(); return reply.promise; };
    client.scan = async () => { scans++; return report; };
    const late = reread();
    await requested.promise;
    const pending = prepareScan(shop.name);
    const rotated = { ...shop, ssh: { ...shop.ssh!, identity_file: "new-key" }, last_report: null };
    setState({ connections: [rotated] });
    expect(currentReport(getState())).toBeNull();
    expect(getState().active).toBeNull();
    setState({ active: shop.name, view: "dashboard", report: { status: "loading" } });
    recordSsh(shop, { ...shop, ssh: { ...shop.ssh!, identity_file: "obsolete" } });
    await pending();
    reply.resolve(partial<Report>({ ...report, findings: [], snapshot: {
      ...report.snapshot, scan_request: { window_minutes: getState().windowMinutes },
    } }));
    await late;
    expect(scans).toBe(0);
    expect(getState()).toMatchObject({ active: shop.name, connections: [rotated], report: { status: "loading" } });
  } finally {
    Object.assign(client, original);
  }
});

test("a demo rescan replaces the prior SSH route's latest report", () => {
  const targets = new DemoSshTargets();
  const first = partial<ConnectionInfo>({ ...shop, last_report: { id: "first" } });
  const next = targets.update(first, { ...shop.ssh!, identity_file: "rotated" });
  const scanned = partial<ConnectionInfo>({ ...next, last_report: { id: "second" } });
  const back = targets.update(scanned, first.ssh!);
  expect(back.last_report).toBeNull();
  expect(targets.update(back, scanned.ssh!).last_report).toEqual(scanned.last_report);
});

test("a committed edit closes once and keeps its warning across failed and successful list refreshes", async () => {
  const client = await api();
  const original = client.connections;
  const saved = { ...shop, environment: "production" as const, save_warning: "durability_unconfirmed" as const };
  let closed = 0;
  try {
    setState({ view: "connections" });
    client.connections = async () => { throw new Error("refresh failed"); };
    expect(showCommittedEdit(shop, saved, () => { closed++; })).toBe(true);
    expect(getState().connections).toEqual([saved]);
    await loadConnections(() => {});
    expect(getState().connectionListFailure).not.toBeNull();
    expect(getState().connections).toEqual([saved]);
    client.connections = async () => [{ ...saved, save_warning: undefined }];
    await loadConnections();
    expect(getState().connections).toEqual([saved]);
    expect(getState().connectionListFailure).toBeNull();
    expect(closed).toBe(1);
  } finally {
    client.connections = original;
  }
});

test("a successful rename retains a report only for its saved target", () => {
  const renamed = { ...shop, name: "orders" };
  recordConnectionRename(shop, renamed);
  expect(getState()).toMatchObject({ active: "orders", finding: "selected", connections: [renamed] });
  const updated = currentReport(getState())!;
  expect(updated.snapshot.connection).toBe("orders");
  expect(dismissalScope(updated, renamed)).toBe(dismissalScope(report, shop));
  expect(editorScope(renamed)).toBe(editorScope(shop));
});

test("a metadata save reporting a new SSH key closes the form without starting a follow-up scan", async () => {
  const client = await api();
  const original = client.connections;
  const current = partial<ConnectionInfo>({ ...shop, last_report: { id: "previous" } });
  const saved = { ...shop, has_secret: true, ssh: { ...shop.ssh!, identity_file: "rotated" }, last_report: null };
  let closed = 0;
  try {
    client.connections = async () => [saved];
    setState({ connections: [current] });
    expect(showCommittedEdit(current, saved, () => { closed++; })).toBe(false);
    expect(closed).toBe(1);
    expect(getState()).toMatchObject({ active: null, connections: [saved], report: { status: "none" } });
    await loadConnections();
  } finally {
    client.connections = original;
  }
});

test("a rename across an SSH key rotation moves preferences without transferring a report", () => {
  const renamed = { ...shop, name: "orders", ssh: { ...shop.ssh!, identity_file: "new-key" }, last_report: null };
  recordConnectionRename(shop, renamed);
  expect(getState()).toMatchObject({ active: null, connections: [renamed], report: { status: "none" } });
  expect(editorScope(renamed)).toBe(editorScope(shop));
  const rescanned = partial<Report>({ snapshot: { ...report.snapshot, connection: renamed.name, id: "after" } });
  expect(dismissalScope(rescanned, renamed)).toBe(dismissalScope(report, shop));
});

test("an externally reused alias cannot carry the previous report or device preferences to its new owner", () => {
  const replacement = { ...shop, name: "orders", preference_scope: "replacement" };
  localStorage.setItem("culprit.population.shop", "previous");
  recordConnectionRename(shop, replacement);
  expect(getState()).toMatchObject({ active: null, connections: [replacement], report: { status: "none" } });
  expect(localStorage.getItem("culprit.population.orders")).toBeNull();
  expect(editorScope(replacement)).not.toBe(editorScope(shop));
});

test("late SSH, metadata and rename completions cannot rewrite a newer saved target", () => {
  for (const current of [
    { ...shop, preference_scope: "newer" },
    { ...shop, ssh: { ...shop.ssh!, identity_file: "newer" } },
  ]) {
    setState({ connections: [current] });
    recordSsh(shop, { ...shop, preference_scope: "stale" });
    expect(showCommittedEdit(shop, { ...shop, has_secret: true, save_warning: "durability_unconfirmed" })).toBe(false);
    recordConnectionRename(shop, { ...shop, name: "renamed" });
    expect(getState().connections).toEqual([current]);
  }
});

test("saved edits and probes send only the selected alias and scope as their target", async () => {
  const calls: [string, Record<string, unknown> | undefined][] = [];
  const invoke: Invoke = async (command, args) => {
    if (command === "begin_connection_test" || command === "cancel_connection_test") return undefined as never;
    const { requestId, ...payload } = args ?? {};
    if (command.startsWith("test_")) expect(requestId).toBeString();
    calls.push([command, payload]);
    return { outcome: { kind: "connected", server: {} } } as never;
  };
  const settings = { environment: "development" as const };
  const client = desktopConnections(invoke);
  await client.testConnectionSettings(shop, settings, undefined, undefined, true);
  await client.setConnectionSettings(shop, settings);
  await client.testSsh(shop, shop.ssh!, undefined, undefined, true);
  await client.setSsh(shop, null);
  await client.setQueryLog(shop, null);
  await desktopFiles(invoke).chooseQueryLog(shop);
  await desktopApprovals(invoke).setAgentAccess(shop, "off");
  await client.renameConnection(shop, "orders");
  await client.removeConnection(shop);
  const target = { name: "shop", preference_scope: "first" };
  expect(calls).toEqual([
    ["test_connection_settings", { target, settings, askedFor: true }],
    ["set_connection_settings", { target, settings }],
    ["test_ssh", { target, ssh: shop.ssh, askedFor: true }],
    ["set_ssh", { target, ssh: null }],
    ["set_query_log", { target, path: null }],
    ["choose_query_log", { target }],
    ["set_agent_access", { target, access: "off" }],
    ["rename_connection", { target, new: "orders" }],
    ["remove_connection", { target }],
  ]);
});

test("a superseded empty list cannot confirm a failed removal or erase the open editor", async () => {
  const client = await api();
  const original = { removeConnection: client.removeConnection, connections: client.connections };
  const lookup = Promise.withResolvers<void>();
  const stale = Promise.withResolvers<ConnectionInfo[]>();
  const editor = new EditorTabStorage(shop, "select 'draft'");
  expect(editor.write(editor.initial)).toBeNull();
  rememberLast(shop);
  try {
    client.removeConnection = async () => { throw new Error("removal failed"); };
    client.connections = () => { lookup.resolve(); return stale.promise; };
    const pending = removeConnection(shop);
    await lookup.promise;
    client.connections = async () => [shop];
    await loadConnections();
    stale.resolve([]);
    await expect(pending).rejects.toThrow("removal failed");
    expect(getState().active).toBe(shop.name);
    expect(lastConnection([shop])).toBe(shop);
    expect(new EditorTabStorage(shop, "").initial).toEqual(editor.initial);
  } finally {
    Object.assign(client, original);
  }
});

test("a delayed removal or rename cannot retire the new owner of a reused alias", async () => {
  const client = await api();
  const original = { removeConnection: client.removeConnection, renameConnection: client.renameConnection, connections: client.connections };
  const replacement = { ...shop, preference_scope: "replacement" };
  expect(connectionDraftKey(replacement)).not.toBe(connectionDraftKey(shop));
  expect(connectionDraftKey({ ...shop, name: "renamed" })).not.toBe(connectionDraftKey(shop));
  try {
    for (const action of ["remove", "rename"]) {
      setState({ active: shop.name, connections: [shop] });
      const started = Promise.withResolvers<void>();
      const reply = Promise.withResolvers<void>();
      const delay = async (target: Parameters<typeof client.removeConnection>[0]) => {
        started.resolve();
        expect(savedConnectionTarget(target)).toEqual({ name: shop.name, preference_scope: shop.preference_scope });
        await reply.promise;
      };
      client.connections = async () => { throw new Error("old refresh"); };
      client.removeConnection = delay;
      client.renameConnection = async (target, name) => { await delay(target); return { ...shop, name }; };
      const commit = action === "remove" ? removeConnection(shop) : renameConnection(shop, "orders");
      await started.promise;
      setState({ connections: [replacement] });
      setState({ active: replacement.name, view: "dashboard", report: { status: "loading" } });
      rememberLast(replacement);
      reply.resolve();
      await commit;
      expect(getState()).toMatchObject({ active: shop.name, connections: [replacement], report: { status: "loading" } });
      expect(lastConnection([replacement])).toBe(replacement);
    }
  } finally {
    Object.assign(client, original);
  }
});

const updated = { ...shop, display: "Updated" };
const interruptedRestores = [
  { when: "the app unmounts", act: (startup: AbortController) => startup.abort(), expected: shop },
  { when: "the user visits Archives and returns", act: () => { openArchive(null); showConnections(); }, expected: shop },
  { when: "the user opens and closes a form", act: () => { showConnections("import"); closeConnectionsPanel("import"); }, expected: shop },
  { when: "a newer list arrived", act: () => loadConnections(), expected: updated },
  { when: "the old read fails after a newer list arrived", act: () => loadConnections(), expected: updated, fail: true },
];

for (const { when, act, expected, fail } of interruptedRestores) {
  test(`startup leaves the current sidebar selection intact when ${when}`, async () => {
    const client = await api();
    const original = client.connections;
    const requested = Promise.withResolvers<void>();
    const pending = Promise.withResolvers<ConnectionInfo[]>();
    const startup = new AbortController();
    let preloads = 0;
    try {
      rememberLast(shop);
      setState({ active: null, connections: [], view: "connections", report: { status: "none" } });
      client.connections = () => { requested.resolve(); return pending.promise; };
      const restore = startWorkspace(startup.signal, () => { preloads++; });
      await requested.promise;
      client.connections = async () => [updated];
      await act(startup);
      if (fail) pending.reject(new Error("superseded"));
      else pending.resolve([shop]);
      await restore;
      expect(preloads).toBe(0);
      expect(getState()).toMatchObject({
        active: null, view: "connections", connectionListFailure: null, connectionsPanel: null, toast: null,
        connections: [expected],
      });
    } finally {
      client.connections = original;
    }
  });
}

test("the startup selection, execution group and windows follow a saved endpoint across renames only", () => {
  const group = { id: "18", qualifiers: { role: "secondary" } };
  const renamed = { ...shop, name: "orders" };
  const replacement = { ...shop, preference_scope: "replacement" };
  const retargeted = new DemoSshTargets().update(shop, { ...shop.ssh!, destination: "other-jump" });
  rememberLast(shop);
  rememberReportView(shop, null, 360);
  rememberReportView(shop, group, 60);
  expect(lastConnection([replacement, renamed])).toBe(renamed);
  expect(rememberedPopulation(renamed)).toEqual(group);
  expect(rememberedWindow(renamed, null)).toBe(360);
  expect(rememberedWindow(renamed, group)).toBe(60);
  for (const other of [replacement, retargeted]) {
    expect(lastConnection([other])).toBeUndefined();
    expect(rememberedPopulation(other)).toBeNull();
    expect(rememberedWindow(other, group)).toBe(DEFAULT_WINDOW);
    expect(rememberedWindow(other, null)).toBe(DEFAULT_WINDOW);
  }
  rememberLast(replacement);
  rememberReportView(replacement, group, 1440);
  forgetReportPreferences(renamed);
  expect(lastConnection([replacement])).toBe(replacement);
  expect(rememberedPopulation(renamed)).toBeNull();
  expect(rememberedWindow(renamed, group)).toBe(DEFAULT_WINDOW);
  expect(rememberedWindow(renamed, null)).toBe(DEFAULT_WINDOW);
  expect(rememberedWindow(replacement, group)).toBe(1440);
});

test("legacy alias-only preferences cannot start a scan or select a group on a replacement", () => {
  localStorage.setItem("culprit.last", shop.name);
  localStorage.setItem("culprit.population.shop", JSON.stringify({ id: "18", qualifiers: {} }));
  localStorage.setItem('culprit.window.["shop","default"]', "360");
  expect(lastConnection([shop])).toBeUndefined();
  expect(rememberedPopulation(shop)).toBeNull();
  expect(rememberedWindow(shop, null)).toBe(DEFAULT_WINDOW);
});
