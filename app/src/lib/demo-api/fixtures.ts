import type { ChangeEvent, Changes } from "../report-events";
import type { Dashboard } from "../../gen/Dashboard";
import type { DashboardLive } from "../../gen/DashboardLive";
import type { DeadlockReport } from "../../gen/DeadlockReport";
import type { DiscoveredDatabase } from "../../gen/DiscoveredDatabase";
import type { Drift } from "../../gen/Drift";
import type { IndexAdvice } from "../../gen/IndexAdvice";
import type { ImportCandidate } from "../../gen/ImportCandidate";
import type { LiveState } from "../../gen/LiveState";
import type { Plan } from "../../gen/Plan";
import type { DatabaseProduct } from "../../gen/DatabaseProduct";
import type { PlanInsights } from "../../gen/PlanInsights";
import type { PlanDiff } from "../../gen/PlanDiff";
import type { QueryProgress } from "../query-progress";
import { queryLookup } from "../report-workload";
import type { Report } from "../../gen/Report";
import type { CheckInfo } from "../../gen/CheckInfo";
import type { WaitSample } from "../api/activity";
import type { WaitsReport } from "../../gen/WaitsReport";
import { fromRust } from "../rust-json";
import type { IncidentHistoryReport } from "../../gen/IncidentHistoryReport";

/** Desktop projections of the saved demo reports. The staging connection's resource samples are synthetic, to show the tier-limit chart. */
const reports: Record<string, () => Promise<Report>> = import.meta.env.DEV
  ? import.meta.glob<Report>("../../../../fixtures/demo/*.report.json", { import: "default" })
  : {};

export const discoverSample: () => Promise<DiscoveredDatabase[]> = import.meta.env.DEV
  ? () => import("../../../../fixtures/discover.sample.json").then((m) => fromRust<DiscoveredDatabase[]>(m.default))
  : async () => [];

/** The advisor's output for each demo connection, presented with the local desktop policy. */
export const adviceSample: () => Promise<Record<string, IndexAdvice>> = import.meta.env.DEV
  ? () => import("../../../../fixtures/index-advice.sample.json").then((m) => fromRust<Record<string, IndexAdvice>>(m.default))
  : async () => ({});

/** The dashboard for each demo connection, projected from the saved report without a live read. */
export const dashboardSample: () => Promise<Record<string, Dashboard>> = import.meta.env.DEV
  ? () => import("../../../../fixtures/dashboard.sample.json").then((m) => fromRust<Record<string, Dashboard>>(m.default))
  : async () => ({});

/** Sessions and blocking chains captured from the demo databases with a planted chain, per engine. */
export const liveSample: () => Promise<Record<string, LiveState> | null> = import.meta.env.DEV
  ? () => import("../../../../fixtures/live.sample.json").then((m) => fromRust<Record<string, LiveState>>(m.default))
  : async () => null;

/** Rust-produced dashboard updates for every subset of the demo's planted sessions. */
export const dashboardLiveSample: () => Promise<Record<string, Record<string, DashboardLive>>> = import.meta.env.DEV
  ? () => import("../../../../fixtures/dashboard-live.sample.json").then((m) => fromRust<Record<string, Record<string, DashboardLive>>>(m.default))
  : async () => ({});

/** Deadlocks captured from the demo databases (and a key-lookup graph), per engine. */
export const deadlockSample: () => Promise<Record<string, DeadlockReport> | null> = import.meta.env.DEV
  ? () => import("../../../../fixtures/deadlocks.sample.json").then((m) => fromRust<Record<string, DeadlockReport>>(m.default))
  : async () => null;

/** "What changed" as the desktop app computed it on the demo databases (Query Store, and scans for PostgreSQL/MySQL). */
export const changesSample: () => Promise<Record<string, Changes> | null> = import.meta.env.DEV
  ? () => import("../../../../fixtures/changes.sample.json").then((m) => fromRust<Record<string, Changes>>(m.default))
  : async () => null;

/** Marks and schema/settings changes around the demo reports' timelines (synthetic). */
export const eventsSample: () => Promise<Record<string, ChangeEvent[]> | null> = import.meta.env.DEV
  ? () => import("../../../../fixtures/events.sample.json").then((m) => fromRust<Record<string, ChangeEvent[]>>(m.default))
  : async () => null;

/** Comparisons and exports the desktop app's Rust code made from plans captured on the demo databases. */
export type ShareSample = {
  compares: { product: DatabaseProduct; names: [string, string]; a: Plan; b: Plan; diff: PlanDiff; reverse: PlanDiff; markdown: string; html: string; plan_markdown: [string, string] }[];
  findings: Record<string, { markdown: string; html?: string }>;
};

export const shareSample: () => Promise<ShareSample | null> = import.meta.env.DEV
  ? () => import("../../../../fixtures/share.sample.json").then((m) => fromRust<ShareSample>(m.default))
  : async () => null;

export const driftSample: () => Promise<Drift | null> = import.meta.env.DEV
  ? () => import("../../../../fixtures/drift.sample.json").then((m) => fromRust<Drift>(m.default))
  : async () => null;

/** The Waits panel's reports and samples, from the demo databases (see fixtures/waits.sample.json). */
type WaitsSidecar = {
  reports: Record<string, WaitsReport | null>;
  samples: Record<string, WaitSample>;
};

export const waitsSample: () => Promise<WaitsSidecar | null> = import.meta.env.DEV
  ? () => import("../../../../fixtures/waits.sample.json").then((m) => fromRust<WaitsSidecar>(m.default))
  : async () => null;

type ActualSample = { last_actual: Record<string, Record<string, Plan>>; progress: Record<string, QueryProgress[]> };

/** Last actual plans captured from the demo SQL Server, and progress frames for the running "reports" session. */
export const actualSample: () => Promise<ActualSample | null> = import.meta.env.DEV
  ? () => import("../../../../fixtures/actual.sample.json").then((m) => fromRust<ActualSample>(m.default))
  : async () => null;

export const importSample: () => Promise<ImportCandidate[]> = import.meta.env.DEV
  ? () => import("../../../../fixtures/import.sample.json").then((m) => fromRust<ImportCandidate[]>(m.default))
  : async () => [];

/** The desktop app computes plan insights live; the demo reads the same output from a sidecar file. */
const insightsSample: () => Promise<Record<string, Record<string, PlanInsights>>> = import.meta.env.DEV
  ? () => import("../../../../fixtures/insights.sample.json").then((m) => fromRust<Record<string, Record<string, PlanInsights>>>(m.default))
  : async () => ({});

// Each demo gets a private copy. Adding insights and recording scans must leave Vite's cached modules intact.
export async function loadReports(): Promise<Report[]> {
  const sources = Object.values(reports);
  if (!sources.length) return [];
  const [saved, insights] = await Promise.all([Promise.all(sources.map((load) => load())), insightsSample()]);
  return saved.map((source) => {
    const report = structuredClone(source);
    const plans = insights[report.snapshot.connection] ?? {};
    const queries = report.snapshot.workload?.queries;
    const byId = queryLookup(queries);
    for (const query of queries ?? []) {
      const plan = query.plan;
      const insight = plans[query.id];
      if (plan && !plan.insights && byId(query.id) && insight) plan.insights = structuredClone(insight);
    }
    return report;
  });
}

export const checksSample: () => Promise<CheckInfo[]> = import.meta.env.DEV
  ? () => import("../../../../fixtures/checks.sample.json").then((m) => fromRust<CheckInfo[]>(m.default))
  : async () => [];

export const incidentSample: () => Promise<IncidentHistoryReport | null> = import.meta.env.DEV
  ? () => import("../../../../fixtures/incident-history.sample.json").then((m) => fromRust<IncidentHistoryReport>(m.default.exact))
  : async () => null;
