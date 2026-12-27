import { expect, test } from "bun:test";
import pg from "../../../fixtures/demo/pg-demo.report.json" with { type: "json" };
import sqlite from "../../../fixtures/demo/sqlite-demo.report.json" with { type: "json" };
import type { Dashboard } from "../gen/Dashboard";
import type { Report } from "../gen/Report";
import { fromRust } from "../test/fixtures";
import { desktopActivity } from "./api/activity";
import { desktopPlans } from "./api/plans";
import { desktopReports } from "./api/reports";
import { demoApi } from "./demo-api";
import { exportOptions } from "./share";
import { demoActivity } from "./demo-api/activity";
import { demoConnections } from "./demo-api/connections";
import { demoEditorApi } from "./demo-api/editor";
import { demoApprovals } from "./demo-api/host";
import { demoPlans } from "./demo-api/plans";
import { demoReports } from "./demo-api/reports";
import { demoTimeline } from "./demo-api/timeline";
import { demoWorkspace } from "./demo-api/workspace";
import { refusal } from "./engines";
import { savedConnectionTarget } from "./saved-target";

test("rename keeps the same report, query plan, editor catalog and approval target in one demo only", async () => {
  const report = fromRust<Report>(pg);
  const workspace = demoWorkspace([report]);
  const connections = demoConnections(workspace);
  const reports = demoReports(workspace);
  const plans = demoPlans(workspace, "mssql");
  const editor = demoEditorApi(workspace);
  const approvals = demoApprovals(workspace, true, "unused");
  const original = (await connections.connections())[0]!;
  const target = await connections.renameConnection(savedConnectionTarget(original), "customer-staging");
  expect(target.preference_scope).toBe(original.preference_scope);
  await expect(reports.latestReport(original, null, null)).rejects.toMatchObject({ code: "not_found" });
  const latest = await reports.latestReport(target, 45, null);
  const request = report.snapshot.scan_request;
  if (!request) throw new Error("The rename test needs a captured scan request.");
  expect(latest?.snapshot.scan_request).toEqual({ ...request, window_minutes: 45 });
  expect((await reports.reportAt(target, report.snapshot.id)).snapshot.scan_request).toEqual(report.snapshot.scan_request);
  expect(await reports.latestReport(target, 45, { id: "another-population", qualifiers: {} })).toBeNull();
  const query = report.snapshot.workload?.queries.find((entry) => entry.plan);
  if (!query?.plan) throw new Error("The demo needs a cached query plan for the rename test.");
  expect(await plans.queryPlan(target, query.id, null, report.snapshot.id)).toEqual(query.plan);
  expect((await editor.catalog(target)).tables).toHaveLength(report.snapshot.tables.length);
  await expect(editor.catalog(original)).rejects.toMatchObject({ code: "not_found" });
  await approvals.setAgentAccess(target, "off");
  expect((await connections.connections())[0]?.agent_access).toBe("off");
  const separate = demoWorkspace([fromRust<Report>(pg)]);
  expect(separate.connections()[0]).toMatchObject({ name: original.name, agent_access: "stats" });
  expect(demoWorkspace([report], { firstRun: true }).connections()).toEqual([]);
});

test("the demo identifies a fixture missing its scan request before offering a connection", () => {
  const report = fromRust<Report>(pg);
  report.snapshot.scan_request = null;
  expect(() => demoWorkspace([report])).toThrow(`Demo fixture ${report.snapshot.connection} is missing scan_request`);
});

test("a missing or stale report cannot select the current dashboard, advice, waits or cached plan", async () => {
  const report = fromRust<Report>(pg);
  const workspace = demoWorkspace([report]);
  const reports = demoReports(workspace);
  const activity = demoActivity(workspace, "postgres");
  const plans = demoPlans(workspace, "postgres");
  const target = savedConnectionTarget(workspace.connections()[0]!);
  const { connection, id, workload } = report.snapshot;
  const query = workload?.queries.find((entry) => entry.plan);
  if (!query?.plan) throw new Error("Expected a cached query plan");
  expect(workspace.displayedReport(connection, id)).toBe(report);
  expect(await plans.queryPlan(target, query.id, null, id)).toEqual(query.plan);
  for (const other of ["", "earlier-scan"]) {
    expect(workspace.displayedReport(connection, other)).toBeNull();
    await expect(reports.dashboard(target, other)).rejects.toMatchObject({ code: "not_found" });
    await expect(reports.indexAdvice(target, other)).rejects.toMatchObject({ code: "not_found" });
    await expect(activity.waits(target, other)).rejects.toMatchObject({ code: "unsupported" });
    await expect(plans.queryPlan(target, query.id, null, other)).rejects.toMatchObject({ code: "unsupported" });
  }
  const former = { ...target, preference_scope: "former-scope" };
  await expect(plans.queryPlan(former, query.id, null, id)).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
  await expect(plans.lastActualPlan(former, query.id, null, id)).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
  await expect(plans.exportQueryPlan(former, id, query.id, null, "native", exportOptions(false))).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
  await expect(reports.brief(former, id, "f1")).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
  await expect(reports.exportFinding(former, id, "f1", "markdown", exportOptions(false))).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
  await expect(reports.indexAdvice(former, id)).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
  await expect(reports.dashboard(former, id)).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
  await expect(activity.dashboardLive(former, {} as Dashboard, "binding")).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
  await expect(activity.waits(former, id)).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
});

test("SSH changes retire pending scans even when the previous route returns before publication", async () => {
  let release!: () => void;
  const read = new Promise<void>((resolve) => { release = resolve; });
  const workspace = demoWorkspace([fromRust<Report>(pg)], { waitForScan: () => read });
  const connections = demoConnections(workspace);
  const reports = demoReports(workspace);
  const original = (await connections.connections())[0]!;
  const pending = reports.scan(original, 60, null);
  const jumped = await connections.setSsh(original, { destination: "bastion", port: null, identity_file: null });
  expect(jumped.preference_scope).not.toBe(original.preference_scope);
  expect(await reports.latestReport(jumped, null, null)).toBeNull();
  await expect(reports.latestReport(original, null, null)).rejects.toMatchObject({ code: "query_failed" });
  await expect(connections.setPassword(original, "stale")).rejects.toMatchObject({ code: "query_failed" });
  const restored = await connections.setSsh(jumped, null);
  expect(restored.last_report).toEqual(original.last_report);
  release();
  await expect(pending).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
  expect((await connections.connections())[0]?.last_report).toEqual(original.last_report);
  const scanned = await reports.scan(restored, 90, null);
  expect((await connections.connections())[0]?.last_report).toMatchObject({
    window_minutes: 90, taken_at: scanned.snapshot.taken_at,
  });
  expect(await reports.reportAt(restored, scanned.snapshot.id)).toEqual(scanned);
});

test("fixture fallbacks cannot grant commands the connection owner refuses", async () => {
  const workspace = demoWorkspace([fromRust<Report>(sqlite)]);
  const connection = workspace.connections()[0]!;
  const activity = demoActivity(workspace, "postgres");
  const plans = demoPlans(workspace, "mssql");
  await expect(activity.live(connection)).rejects.toEqual(refusal(connection.engine, "sessions"));
  await expect(activity.deadlocks(connection, 1)).rejects.toEqual(refusal(connection.engine, "deadlocks"));
  await expect(plans.lastActualPlan(connection, "1", null, connection.last_report!.id)).rejects.toEqual(refusal(connection.engine, "last_actual_plan"));
  await expect(demoConnections(workspace).validatePasswordTarget(connection)).rejects.toMatchObject({ code: "invalid_input" });
});

test("a demo keeps its timeline marks to itself and marks only the connection on screen", async () => {
  const timeline = () => {
    const workspace = demoWorkspace([fromRust<Report>(pg)]);
    return { target: savedConnectionTarget(workspace.connections()[0]!), ...demoTimeline(workspace) };
  };
  const [first, second] = [timeline(), timeline()];
  const { target } = first;
  const request = { start: "2026-01-01T10:00:00Z", end: "2026-01-01T11:00:00Z", hours: null, cloud: false, refresh: false };
  const former = { ...target, preference_scope: "former" };
  await expect(first.mark(former, "deploy", request.start)).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
  const mark = await first.mark(target, "  deploy  ", request.start);
  await expect(first.unmark(former, mark.id)).rejects.toMatchObject({ detail: { "collection-stopped": "source-changed" } });
  expect((await first.events(target, request)).events).toMatchObject([{ mark_id: mark.id, title: { text: "deploy" } }]);
  expect((await second.events(target, request)).events).toEqual([]);
  await first.unmark(target, mark.id);
  expect((await first.events(target, request)).events).toEqual([]);
});

test("the browser host leaves unsupported commands disabled", async () => {
  const first = await demoApi();
  const local = { name: "local", preference_scope: "shown" };
  await expect(first.runApproved(local, "DELETE FROM example", 1, "token")).rejects.toMatchObject({ code: "unsupported" });
  expect((await first.checkStatement("postgres", "DELETE FROM example")).warning).toBeTruthy();
  expect((await first.checkStatement("postgres", "SELECT 1")).reads_only).toBe(true);
});

test("desktop plans, reports and activity adapters project SavedConnectionTarget for all pinned commands", async () => {
  const calls: Array<{ command: string; args: Record<string, unknown> | undefined }> = [];
  const invoke = async <T>(command: string, args?: Record<string, unknown>): Promise<T> => {
    calls.push({ command, args });
    return undefined as T;
  };
  const fullRow = { name: "shop", preference_scope: "scope-42", extra: "stripped" } as {
    name: string;
    preference_scope: string;
    extra: string;
  };
  const expectedTarget = { name: "shop", preference_scope: "scope-42" };
  const plans = desktopPlans(invoke);
  const reports = desktopReports(invoke);
  const activity = desktopActivity(invoke);

  await plans.queryPlan(fullRow, "q1", "p1", "rep-1", true);
  await plans.lastActualPlan(fullRow, "q1", null, "rep-1", false);
  await plans.exportQueryPlan(fullRow, "rep-1", "q1", "p1", "native", exportOptions(true));
  await reports.brief(fullRow, "rep-1", "f-1");
  await reports.exportFinding(fullRow, "rep-1", "f-1", "markdown", exportOptions(false));
  await reports.indexAdvice(fullRow, "rep-1");
  await reports.dashboard(fullRow, "rep-1");
  await activity.dashboardLive(fullRow, { report_id: "rep-1" } as Dashboard, "bind-1");
  await activity.waits(fullRow, "rep-1");

  expect(calls).toEqual([
    { command: "query_plan", args: { target: expectedTarget, queryId: "q1", planId: "p1", reportId: "rep-1", askedFor: true } },
    { command: "last_actual_plan", args: { target: expectedTarget, queryId: "q1", planId: null, reportId: "rep-1", askedFor: false } },
    { command: "export_query_plan", args: { target: expectedTarget, reportId: "rep-1", queryId: "q1", planId: "p1", format: "native", options: exportOptions(true) } },
    { command: "brief", args: { target: expectedTarget, reportId: "rep-1", findingId: "f-1" } },
    { command: "export_finding", args: { target: expectedTarget, reportId: "rep-1", findingId: "f-1", format: "markdown", options: exportOptions(false) } },
    { command: "index_advice", args: { target: expectedTarget, reportId: "rep-1" } },
    { command: "dashboard", args: { target: expectedTarget, reportId: "rep-1" } },
    { command: "dashboard_live", args: { target: expectedTarget, reportId: "rep-1", binding: "bind-1" } },
    { command: "waits", args: { target: expectedTarget, reportId: "rep-1" } },
  ]);
});
