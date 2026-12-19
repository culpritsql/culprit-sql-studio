import { afterEach, beforeEach, expect, test } from "bun:test";
import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { Report } from "../gen/Report";
import { partial } from "../test/fixtures";
import { api } from "./api";
import { DemoSshTargets } from "./demo-ssh";
import { dismissalScope } from "./dismissals";
import { editorScope } from "./editor-tabs";
import { getState, currentReport, loadConnections, recordConnectionRename, recordSsh, setState, showCommittedEdit } from "./store";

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

test("a credential-only SSH save preserves more recent scan metadata and the active target", () => {
  const next = new DemoSshTargets().update(shop, { ...shop.ssh!, identity_file: "new-key" });
  const latest = partial<ConnectionInfo>({ ...shop, agent_access: "off", last_report: { id: "fresh" } });
  setState({ connections: [latest] });
  recordSsh(shop, { ...next, save_warning: "durability_unconfirmed" });
  expect(getState().connections).toEqual([{ ...latest, ssh: next.ssh, save_warning: "durability_unconfirmed" }]);
  expect(currentReport(getState())).toBe(report);
  expect(editorScope(next)).toBe(editorScope(shop));
  expect(dismissalScope(report, next)).toBe(dismissalScope(report, shop));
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

test("an externally reused alias cannot carry the previous report or device preferences to its new owner", () => {
  const replacement = { ...shop, name: "orders", preference_scope: "replacement" };
  localStorage.setItem("culprit.population.shop", "previous");
  recordConnectionRename(shop, replacement);
  expect(getState()).toMatchObject({ active: null, connections: [replacement], report: { status: "none" } });
  expect(localStorage.getItem("culprit.population.orders")).toBeNull();
  expect(editorScope(replacement)).not.toBe(editorScope(shop));
});

test("late SSH, metadata and rename completions cannot rewrite a newer saved target", () => {
  const current = { ...shop, preference_scope: "newer" };
  setState({ connections: [current] });
  recordSsh(shop, { ...shop, preference_scope: "stale" });
  expect(showCommittedEdit(shop, { ...shop, has_secret: true, save_warning: "durability_unconfirmed" })).toBe(false);
  recordConnectionRename(shop, { ...shop, name: "renamed" });
  expect(getState().connections).toEqual([current]);
});
