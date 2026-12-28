import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { QueryStat } from "../lib/report-workload";
import type { Engine } from "../gen/Engine";
import type { EngineFact } from "../gen/EngineFact";
import type { IndexStat } from "../gen/IndexStat";
import type { JobEntry } from "../gen/JobEntry";
import type { Report } from "../gen/Report";
import type { Snapshot } from "../gen/Snapshot";
import type { TableStat } from "../gen/TableStat";
import { admitEngine, ENGINES } from "../lib/engines";
import { engineBadgeLogo, productUi } from "../lib/product-ui";
import { seventh, withSeventhProfile } from "../test/seventh-engine";
import { readsPerRun, resourceValue } from "./query-measurements";
import { partial } from "../test/fixtures";
import { jobsEvidence, JOBS_SOURCE } from "../test/jobs";
import { managedInstanceHistoryHealthReport } from "../test/managed-instance-resources";
import { t } from "../lib/i18n";
import { extractNativeFailures, fromNativeFailureFact, matchNativeFailureRow } from "./failure-evidence";
import { extractNativeJobs, fromNativeJobsFact, matchNativeJobEntry, renderNativeJobExecutionTime, resolveNativeJobsHeader } from "./job-evidence";
import {
  archiveLookupPanels, archivePanels, enginePanels, healthLeadPanelFor, NativeHealthPanels,
  NativeOperationalHealthCards, NativeOperationalHealthDetails,
  NativeQueryWork, NativeSchemaIndexRows, NativeSchemaTableHeaderPanels, NativeSchemaTableTags,
} from "./engine-panels";
import {
  extractNativeCleanupReads, extractNativeRetention, hasNativeHealthEvidence,
  hasNativeHealthReadIssue, hasNativeInstanceResourceOriginals, hasNativeOperationalHealth,
  hasNativeTerminationHistory, matchNativeCleanupFact, nativeSessionMemory, resolveNativeNodeHealthSummary,
} from "./health-evidence";

const engine = "eighth" as Engine;
const snapshot = partial<Snapshot>({ server: { engine }, observations: [], sources: [] });
const report = partial<Report>({ sections: [], snapshot });
const table = partial<TableStat>({ schema: "sales", name: "orders" });
const index = partial<IndexStat>({ schema: "sales", table: "orders", name: "orders_id" });

test("direct lookups already omit native UI for an unregistered id", () => {
  const fact = { engine } as EngineFact;
  expect(healthLeadPanelFor(engine)).toBeUndefined();
  expect(renderToStaticMarkup(<NativeSchemaTableHeaderPanels report={report} table={table} sourceState={null} />)).toBe("");
  expect(renderToStaticMarkup(<NativeSchemaTableTags report={report} table={table} sourceState={null} />)).toBe("");
  expect(renderToStaticMarkup(<NativeSchemaIndexRows report={report} index={index} sourceState={null} />)).toBe("");
  expect(fromNativeJobsFact(fact)).toBeNull();
  expect(fromNativeFailureFact(fact)).toBeNull();
  expect(matchNativeFailureRow(fact, 0)).toBeNull();
});

test("shared registry readers skip an unregistered id and keep their empty results", () => {
  const routes = {
    archivePanels: [archivePanels, []],
    archiveLookupPanels: [archiveLookupPanels, []],
    queryWork: [() => renderToStaticMarkup(<NativeQueryWork query={partial<QueryStat>({})} target={null} />), ""],
    operationalHealth: [() => hasNativeOperationalHealth(report), false],
    healthCards: [() => renderToStaticMarkup(<NativeOperationalHealthCards report={report} />), ""],
    healthDetails: [() => renderToStaticMarkup(<NativeOperationalHealthDetails report={report} />), ""],
    instanceResources: [() => hasNativeInstanceResourceOriginals(snapshot), false],
    healthEvidence: [() => hasNativeHealthEvidence(report), false],
    healthReadIssue: [() => hasNativeHealthReadIssue(report), false],
    healthPanels: [() => renderToStaticMarkup(<NativeHealthPanels report={report} group="storage" />), ""],
    cleanupReads: [() => extractNativeCleanupReads(snapshot), []],
    cleanupFact: [() => matchNativeCleanupFact(), null],
    retention: [() => extractNativeRetention(snapshot), null],
    jobs: [() => extractNativeJobs(snapshot), null],
    jobsHeader: [() => resolveNativeJobsHeader(null), null],
    jobEntry: [() => matchNativeJobEntry(partial<JobEntry>({}), { kind: "engine", data: { engine } as EngineFact }), false],
    jobTime: [() => renderNativeJobExecutionTime({ kind: "utc", started_at: "2026-01-01T00:00:00Z", reported_until: null }), null],
    failures: [() => extractNativeFailures(snapshot), null],
    memory: [() => nativeSessionMemory(report), null],
    termination: [() => hasNativeTerminationHistory(snapshot), false],
    nodeHealth: [() => resolveNativeNodeHealthSummary(snapshot), null],
  } as const;
  const roster = ENGINES.splice(0, ENGINES.length, engine);
  try {
    for (const [route, [call, expected]] of Object.entries(routes)) expect(call(), route).toEqual(expected);
  } finally {
    ENGINES.splice(0, ENGINES.length, ...roster);
  }
});

test("registry lookup cannot alter published entries, product assets or panels", () => {
  const product = productUi("postgres", "TimescaleDB 2.31")!;
  const logo = product.logo;
  expect(Reflect.set(product, "logo", "changed")).toBe(false);
  expect(Reflect.set(enginePanels("postgres")!, "CountedDeadlockDetails", undefined)).toBe(false);
  expect(engineBadgeLogo("postgres", "timescale")).toBe(logo);
  expect(engineBadgeLogo("mysql", "timescale")).toBeUndefined();
  expect(engineBadgeLogo("postgres", "mariadb")).toBeUndefined();
});

test("an absent first registration leaves later jobs and resource rendering available", () => {
  const evidence = jobsEvidence();
  const snapshot = partial<Snapshot>({ observations: [{ source: JOBS_SOURCE, scope: "database", body: { kind: "engine", data: evidence.fact } }] });
  const query = partial<QueryStat>({
    executions: 1,
    costs: { native: { engine: "clickhouse", facts: { bytes_read: 72n, max_memory_bytes: 38n, cpu_samples: 1n, total_cpu_us: 16n, latency_samples: 1n, p95_ms: 1, stddev_ms: 0, network_send_us: null, examples: [] } } },
  });
  ENGINES.unshift(engine);
  try {
    expect(extractNativeJobs(snapshot)?.fact).toEqual(evidence.fact);
    expect(resolveNativeJobsHeader(null)).toBeNull();
    expect(resolveNativeJobsHeader(evidence)?.source).toBe(JOBS_SOURCE);
    expect(renderToStaticMarkup(<NativeQueryWork query={query} target={null} />)).toContain(t("ui.clickhouse.resource_use"));
  } finally {
    ENGINES.shift();
  }
});

test("query measures retain portable counters without registered native selectors", () => {
  const query = partial<QueryStat>({
    cpu_time_ms: 10,
    executions: 2,
    costs: { native: { engine: "clickhouse", facts: { bytes_read: 0n, max_memory_bytes: 13n, p95_ms: null, examples: [] } } },
  });
  const stored = partial<QueryStat>({ executions: 2, costs: { native: { engine: "yugabyte", facts: { rows_scanned: 0 } } } });
  const roster = ENGINES.splice(0, ENGINES.length, engine);
  try {
    expect(resourceValue(query, "cpu")).toBe(10);
    expect(resourceValue(query, "bytes_read")).toBeNull();
    expect(readsPerRun(stored, { readsPerRun: 6 })).toBe(6);
  } finally {
    ENGINES.splice(0, ENGINES.length, ...roster);
  }
});

test("archive panels retain their order when the roster begins with an unregistered engine", async () => {
  const archiveOrder = archivePanels().map(([id]) => id);
  expect(archiveOrder.length).toBeGreaterThan(0);
  const isolatedModule = "./engine-panels.tsx?unregistered-roster";
  ENGINES.unshift(engine);
  try {
    const isolated: typeof import("./engine-panels") = await import(isolatedModule);
    expect(isolated.archivePanels().map(([id]) => id)).toEqual(archiveOrder);
    expect(productUi(engine)).toBeUndefined();
    expect(productUi("constructor" as Engine)).toBeUndefined();
  } finally {
    ENGINES.shift();
  }
});

test("an admitted engine can have a complete profile and an empty native registry", () => {
  withSeventhProfile(() => {
    expect(admitEngine(seventh)?.label).toBe("Seventh");
    expect(enginePanels(seventh)).toEqual({});
    expect(productUi(seventh)).toBeUndefined();
    expect(healthLeadPanelFor(seventh)).toBeUndefined();
    expect(enginePanels(engine)).toBeUndefined();
  });
});

test("report health panels and evidence dispatch directly to the snapshot owner in O(1)", () => {
  const mssqlReport = managedInstanceHistoryHealthReport();
  expect(hasNativeHealthEvidence(mssqlReport)).toBe(true);
  expect(renderToStaticMarkup(<NativeHealthPanels report={mssqlReport} group="cpu-memory" />)).toContain(t("view.mi_resources.title"));

  const mismatched = {
    ...mssqlReport,
    snapshot: { ...mssqlReport.snapshot, server: { ...mssqlReport.snapshot.server, engine: "postgres" as Engine } },
  };
  expect(hasNativeHealthEvidence(mismatched)).toBe(false);
  expect(renderToStaticMarkup(<NativeHealthPanels report={mismatched} group="cpu-memory" />)).toBe("");
});
