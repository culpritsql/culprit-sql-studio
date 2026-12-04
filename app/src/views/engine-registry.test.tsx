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
import { admitEngine, ENGINES } from "../lib/engines";
import { planFileAccept } from "../lib/plans";
import { seventh, withSeventhProfile } from "../test/seventh-engine";
import { readsPerRun, resourceValue } from "./query-measurements";
import { partial } from "../test/fixtures";
import { jobsEvidence, JOBS_SOURCE } from "../test/jobs";
import { t } from "../lib/i18n";
import {
  archiveLookupPanels, archivePanels, extractNativeActivityHistory, extractNativeCleanupReads,
  extractNativeFailures, extractNativeJobs, extractNativeSessionMemory, fromNativeFailureFact,
  fromNativeJobsFact, hasNativeHealthEvidence, hasNativeHealthReadIssue, hasNativeInstanceResourceOriginals,
  engineUi, engineViews, looksLikePlan, jobSources, hasNativeOperationalHealth, hasNativeTerminationHistory, healthLeadPanelFor, matchNativeCleanupFact,
  matchNativeFailureRow, matchNativeJobEntry, NativeHealthPanels, NativeOperationalHealthCards,
  NativeOperationalHealthDetails, NativeOperationalHealthLeadCards, NativeQueryWork, NativeSchemaIndexRows,
  NativeSchemaTableHeaderPanels, renderNativeJobExecutionTime, resolveNativeJobsHeader, resolveNativeNodeHealthSummary,
} from "./engine-registry";

const engine = "eighth" as Engine;
const snapshot = partial<Snapshot>({ server: { engine }, observations: [], sources: [] });
const report = partial<Report>({ snapshot });
const table = partial<TableStat>({ schema: "sales", name: "orders" });
const index = partial<IndexStat>({ schema: "sales", table: "orders", name: "orders_id" });

test("direct lookups already omit native UI for an unregistered id", () => {
  const fact = { engine } as EngineFact;
  expect(healthLeadPanelFor(engine)).toBeUndefined();
  expect(renderToStaticMarkup(<NativeSchemaTableHeaderPanels report={report} table={table} sourceState={null} />)).toBe("");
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
    healthLeadCards: [() => renderToStaticMarkup(<NativeOperationalHealthLeadCards report={report} />), ""],
    healthCards: [() => renderToStaticMarkup(<NativeOperationalHealthCards report={report} />), ""],
    healthDetails: [() => renderToStaticMarkup(<NativeOperationalHealthDetails report={report} />), ""],
    instanceResources: [() => hasNativeInstanceResourceOriginals(snapshot), false],
    healthEvidence: [() => hasNativeHealthEvidence(report), false],
    healthReadIssue: [() => hasNativeHealthReadIssue(report), false],
    healthPanels: [() => renderToStaticMarkup(<NativeHealthPanels report={report} />), ""],
    cleanupReads: [() => extractNativeCleanupReads(snapshot), []],
    cleanupFact: [() => matchNativeCleanupFact(), null],
    jobs: [() => extractNativeJobs(snapshot), null],
    jobsHeader: [() => resolveNativeJobsHeader(null, []), null],
    jobEntry: [() => matchNativeJobEntry(partial<JobEntry>({}), { kind: "engine", data: { engine } as EngineFact }), false],
    jobTime: [() => renderNativeJobExecutionTime({ kind: "utc", started_at: "2026-01-01T00:00:00Z", reported_until: null }), null],
    failures: [() => extractNativeFailures(snapshot), null],
    activity: [() => extractNativeActivityHistory(snapshot), null],
    memory: [() => extractNativeSessionMemory(snapshot), null],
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

test("registry lookup cannot alter published entries, product assets, panels or job sources", () => {
  const entry = engineUi("postgres")!;
  const logo = entry.logo;
  const product = entry.productLogos!.timescale;
  const sources = [...entry.views.jobSources!];
  expect(Reflect.set(entry, "logo", "changed")).toBe(false);
  expect(Reflect.set(entry.productLogos!, "timescale", "changed")).toBe(false);
  expect(Reflect.set(entry.views, "extractJobs", undefined)).toBe(false);
  expect(Reflect.set(entry.views.jobSources!, 0, "changed")).toBe(false);
  expect(engineUi("postgres")?.logo).toBe(logo);
  expect(engineUi("postgres")?.productLogos?.timescale).toBe(product);
  expect(engineUi("postgres")?.views.jobSources).toEqual(sources);
});

test("an absent first registration leaves later jobs and resource rendering available", () => {
  const evidence = jobsEvidence();
  const snapshot = partial<Snapshot>({ observations: [{ source: JOBS_SOURCE, scope: "database", body: { kind: "engine", data: evidence.fact } }] });
  const query = partial<QueryStat>({
    executions: 1,
    costs: { clickhouse: { bytes_read: 72n, max_memory_bytes: 38n, cpu_samples: 1n, total_cpu_us: 16n, latency_samples: 1n, p95_ms: 1, examples: [] } },
  });
  ENGINES.unshift(engine);
  try {
    expect(extractNativeJobs(snapshot)?.fact).toEqual(evidence.fact);
    expect(resolveNativeJobsHeader(null, [])).toBeNull();
    expect(resolveNativeJobsHeader(evidence, [])?.source).toBe(JOBS_SOURCE);
    expect(renderToStaticMarkup(<NativeQueryWork query={query} target={null} />)).toContain(t("ui.clickhouse.resource_use"));
  } finally {
    ENGINES.shift();
  }
});

test("query measures retain portable counters without registered native selectors", () => {
  const query = partial<QueryStat>({
    cpu_time_ms: 10,
    executions: 2,
    logical_reads: 12,
    costs: {
      clickhouse: { bytes_read: 0n, max_memory_bytes: 13n, p95_ms: null, examples: [] },
      docdb: { rows_scanned: 0 },
    },
  });
  const roster = ENGINES.splice(0, ENGINES.length, engine);
  try {
    expect(resourceValue(query, "cpu")).toBe(10);
    expect(resourceValue(query, "bytes_read")).toBeNull();
    expect(readsPerRun(query)).toBe(6);
  } finally {
    ENGINES.splice(0, ENGINES.length, ...roster);
  }
});

test("job sources retain their order even when the roster begins with an unregistered engine", async () => {
  const expected = jobSources();
  expect(expected.length).toBeGreaterThan(0);
  const archiveOrder = archivePanels().map(([id]) => id);
  expect(archiveOrder.length).toBeGreaterThan(0);
  const isolatedModule = "./engine-registry.tsx?unregistered-roster";
  ENGINES.unshift(engine);
  try {
    const isolated: typeof import("./engine-registry") = await import(isolatedModule);
    expect(isolated.jobSources()).toEqual(expected);
    expect(isolated.archivePanels().map(([id]) => id)).toEqual(archiveOrder);
    expect(engineUi(engine)).toBeUndefined();
    expect(engineUi("constructor" as Engine)).toBeUndefined();
  } finally {
    ENGINES.shift();
  }
});

test("an admitted engine can have a complete profile and an empty native registry", () => {
  withSeventhProfile(() => {
    expect(admitEngine(seventh)?.label).toBe("Seventh");
    expect(engineViews(seventh)).toEqual({});
    expect(healthLeadPanelFor(seventh)).toBeUndefined();
    expect(engineViews(engine)).toBeUndefined();
  });
});

test("registered clipboard hints preserve native plan detection and the generated file choices", () => {
  for (const text of [
    "   <ShowPlanXML />",
    '[{"Plan": {"Node Type": "Seq Scan"}}]',
    '{"query_block": {}}',
    'Seq Scan (cost=0.00..1.07 rows=7 width=12)',
    'EXPLAIN: -> Table scan on orders (cost=0.4 rows=1)',
    'QUERY PLAN\n`--SCAN orders',
  ]) expect(looksLikePlan(text), text).toBe(true);
  expect(looksLikePlan("SELECT id FROM orders")).toBe(false);
  expect(planFileAccept()).toBe(".sqlplan,.json,.txt,.xml");
});
