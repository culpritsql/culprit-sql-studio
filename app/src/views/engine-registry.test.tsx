import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Engine } from "../gen/Engine";
import type { EngineFact } from "../gen/EngineFact";
import type { IndexStat } from "../gen/IndexStat";
import type { JobEntry } from "../gen/JobEntry";
import type { QueryStat } from "../gen/QueryStat";
import type { Report } from "../gen/Report";
import type { Snapshot } from "../gen/Snapshot";
import type { TableStat } from "../gen/TableStat";
import { ENGINES } from "../lib/engines";
import { partial } from "../test/fixtures";
import {
  archiveLookupPanels, archivePanels, extractNativeActivityHistory, extractNativeCleanupReads,
  extractNativeFailures, extractNativeJobs, extractNativeSessionMemory, fromNativeFailureFact,
  fromNativeJobsFact, hasNativeHealthEvidence, hasNativeHealthReadIssue, hasNativeInstanceResourceOriginals,
  hasNativeOperationalHealth, hasNativeTerminationHistory, healthLeadPanelFor, matchNativeCleanupFact,
  matchNativeFailureRow, matchNativeJobEntry, NativeHealthPanels, NativeOperationalHealthCards,
  NativeOperationalHealthDetails, NativeOperationalHealthLeadCards, NativeQueryWork, NativeSchemaIndexRows,
  NativeSchemaTableHeaderPanels, renderNativeJobExecutionTime, resolveNativeJobsHeader, resolveNativeNodeHealthSummary,
} from "./engine-registry";

const engine = "unregistered" as Engine;
const snapshot = partial<Snapshot>({ server: { engine }, observations: [], sources: [] });
const report = partial<Report>({ snapshot });
const table = partial<TableStat>({ schema: "sales", name: "orders" });
const index = partial<IndexStat>({ schema: "sales", table: "orders", name: "orders_id" });

test("direct lookups already omit native UI for an unregistered id", () => {
  // Landing 1: retain these empty native slots so the generic UI can render independently.
  const fact = { engine } as EngineFact;
  expect(healthLeadPanelFor(engine)).toBeUndefined();
  expect(renderToStaticMarkup(<NativeSchemaTableHeaderPanels report={report} table={table} sourceState={null} />)).toBe("");
  expect(renderToStaticMarkup(<NativeSchemaIndexRows report={report} index={index} sourceState={null} />)).toBe("");
  expect(fromNativeJobsFact(fact)).toBeNull();
  expect(fromNativeFailureFact(fact)).toBeNull();
  expect(matchNativeFailureRow(fact, 0)).toBeNull();
});

test("shared registry readers currently fail when the roster has an unregistered id", () => {
  // Landing 1: run only registered contributions. Without matching evidence return
  // empty fragments, false, null or the existing generic header, as appropriate.
  const routes = {
    archivePanels,
    archiveLookupPanels,
    queryWork: () => renderToStaticMarkup(<NativeQueryWork query={partial<QueryStat>({})} target={null} />),
    operationalHealth: () => hasNativeOperationalHealth(report),
    healthLeadCards: () => renderToStaticMarkup(<NativeOperationalHealthLeadCards report={report} />),
    healthCards: () => renderToStaticMarkup(<NativeOperationalHealthCards report={report} />),
    healthDetails: () => renderToStaticMarkup(<NativeOperationalHealthDetails report={report} />),
    instanceResources: () => hasNativeInstanceResourceOriginals(snapshot),
    healthEvidence: () => hasNativeHealthEvidence(report),
    healthReadIssue: () => hasNativeHealthReadIssue(report),
    healthPanels: () => renderToStaticMarkup(<NativeHealthPanels report={report} />),
    cleanupReads: () => extractNativeCleanupReads(snapshot),
    cleanupFact: () => matchNativeCleanupFact(),
    jobs: () => extractNativeJobs(snapshot),
    jobsHeader: () => resolveNativeJobsHeader(null, []),
    jobEntry: () => matchNativeJobEntry(partial<JobEntry>({}), { kind: "engine", data: { engine } as EngineFact }),
    jobTime: () => renderNativeJobExecutionTime({ kind: "utc", started_at: "2026-01-01T00:00:00Z", reported_until: null }),
    failures: () => extractNativeFailures(snapshot),
    activity: () => extractNativeActivityHistory(snapshot),
    memory: () => extractNativeSessionMemory(snapshot),
    termination: () => hasNativeTerminationHistory(snapshot),
    nodeHealth: () => resolveNativeNodeHealthSummary(snapshot),
  };
  ENGINES.unshift(engine);
  try {
    for (const [route, call] of Object.entries(routes)) expect(call, route).toThrow(TypeError);
  } finally {
    ENGINES.shift();
  }
});

test("job source initialization currently fails when an engine has no UI entry", async () => {
  // Landing 1: initialize job sources from the registered owners only.
  const isolatedModule = "./engine-registry.tsx?unregistered-roster";
  ENGINES.unshift(engine);
  try {
    await expect(import(isolatedModule)).rejects.toThrow(TypeError);
  } finally {
    ENGINES.shift();
  }
});
