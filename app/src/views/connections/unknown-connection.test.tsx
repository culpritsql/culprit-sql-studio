import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import { api } from "../../lib/api";
import { unsupportedEngineMessage } from "../../lib/engines";
import { getState, loadConnections, openConnection, removeConnection, setState } from "../../lib/store";
import { unknownEngine } from "../../test/seventh-engine";
import { ConnectionCard } from "./ConnectionCard";

test("an unknown saved connection can be listed and removed without starting a report", async () => {
  const unknown: ConnectionInfo = {
    name: "unavailable-engine",
    engine: unknownEngine,
    environment: "development",
    host: "db.example",
    port: null,
    database: "orders",
    user: null,
    auth: "password",
    preference_scope: "unknown-fixture", has_secret: true,
    display: "db.example",
    last_report: null,
    agent_access: "off",
    query_log: null,
  };
  const existing = getState();
  const client = await api();
  const original = {
    connections: client.connections,
    removeConnection: client.removeConnection,
    reportAt: client.reportAt,
    scan: client.scan,
    latestReport: client.latestReport,
  };
  let saved = [unknown];
  const removals: string[] = [];
  let reportCalls = 0;
  const unexpectedReport = async () => {
    reportCalls += 1;
    throw new Error("The unadmitted connection reached the report API");
  };
  try {
    client.connections = async () => saved;
    client.removeConnection = async ({ name, preference_scope }) => {
      expect(preference_scope).toBe(unknown.preference_scope);
      removals.push(name);
      saved = saved.filter((connection) => connection.name !== name);
    };
    client.latestReport = unexpectedReport;
    client.reportAt = unexpectedReport;
    client.scan = unexpectedReport;
    await loadConnections();
    expect(getState().connections).toEqual([unknown]);
    const card = renderToStaticMarkup(<ConnectionCard connection={getState().connections[0]!} />);
    expect(card).toContain(unknown.name);
    expect(card).toContain(unsupportedEngineMessage(unknownEngine));
    expect(card).not.toContain("<img");
    await openConnection(unknown.name);
    expect(reportCalls).toBe(0);
    expect(getState().active).toBeNull();
    expect(getState().report).toEqual({ status: "unsupported-engine", engine: unknownEngine });
    await removeConnection(unknown);
    await loadConnections();
    expect(removals).toEqual([unknown.name]);
    expect(getState().connections).toEqual([]);
  } finally {
    Object.assign(client, original);
    setState(existing);
  }
});
