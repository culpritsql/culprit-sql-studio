import type { ComponentType, ReactNode } from "react";
import type { ArchiveLookupProps } from "../components/ProviderEvidencePanels";
import type { ActivityHistory } from "../gen/ActivityHistory";
import type { CleanupSnapshot } from "../gen/CleanupSnapshot";
import type { DatabaseIdentity } from "../gen/DatabaseIdentity";
import type { Engine } from "../gen/Engine";
import type { EngineFact } from "../gen/EngineFact";
import type { IndexStat } from "../gen/IndexStat";
import type { JobEntry } from "../gen/JobEntry";
import type { JobExecutionTime } from "../gen/JobExecutionTime";
import type { NativeReadContext } from "../gen/NativeReadContext";
import type { Observation } from "../gen/Observation";
import type { ObservationBody } from "../gen/ObservationBody";
import type { QueryStat } from "../gen/QueryStat";
import type { Report } from "../gen/Report";
import type { SessionMemorySnapshot } from "../gen/SessionMemorySnapshot";
import type { SharedResourceIdentity } from "../gen/SharedResourceIdentity";
import type { Snapshot } from "../gen/Snapshot";
import type { SourceOutcome } from "../gen/SourceOutcome";
import type { SourceState } from "../gen/SourceState";
import type { StateSourceCoverage } from "../gen/StateSourceCoverage";
import type { TableStat } from "../gen/TableStat";
import type { WindowTelemetry } from "../gen/WindowTelemetry";
import { ENGINES } from "../lib/engines";
import { t } from "../lib/i18n";
import { clickhouseViews } from "./clickhouse";
import { mssqlViews } from "./mssql";
import { mysqlViews } from "./mysql";
import { postgresViews } from "./postgres";
import { sqliteViews } from "./sqlite";
import { yugabyteViews } from "./yugabyte";

export type JobsViewEvidence = {
  context: NativeReadContext;
  read_complete: boolean;
  sources: StateSourceCoverage[];
  observations: Observation[];
  fact: EngineFact;
};

export type JobsHeaderPresentation = {
  source: string;
  scope: string;
  title: string;
  windowNote?: ReactNode;
};

export type NativeFailureViewEvidence = {
  source: string;
  observed_from: string;
  observed_until: string;
  resource: SharedResourceIdentity | null;
  fact: EngineFact;
};

export type NativeFailureRowPresentation = {
  eventTime: ReactNode;
  metadata: ReactNode;
};

export type NativeEngineViews = {
  hasOperationalHealth?: (report: Report) => boolean;
  OperationalHealthLeadCards?: ComponentType<{ report: Report }>;
  OperationalHealthCards?: ComponentType<{ report: Report }>;
  OperationalHealthDetails?: ComponentType<{ report: Report }>;
  hasInstanceResourceOriginals?: (snapshot: Snapshot) => boolean;
  hasHealthEvidence?: (report: Report) => boolean;
  hasHealthReadIssue?: (report: Report) => boolean;
  HealthLeadPanel?: ComponentType<{ snapshot: Snapshot }>;
  HealthPanels?: ComponentType<{ report: Report }>;
  ArchivePanel?: ComponentType<{ telemetry: WindowTelemetry }>;
  ArchiveLookupPanel?: ComponentType<ArchiveLookupProps>;
  QueryWork?: ComponentType<{ query: QueryStat; target: DatabaseIdentity | null }>;
  SchemaTableHeaderPanels?: ComponentType<{ report: Report; table: TableStat; sourceState: SourceState | null }>;
  SchemaIndexRows?: ComponentType<{ report: Report; index: IndexStat; sourceState: SourceState | null }>;
  extractCleanupReads?: (snapshot: Pick<Snapshot, "observations">) => CleanupSnapshot[];
  matchCleanupFact?: (body?: ObservationBody) => { detail: ReactNode } | null;
  jobSources?: readonly string[];
  extractJobs?: (snapshot: Pick<Snapshot, "observations">) => JobsViewEvidence | null;
  fromJobsFact?: (fact: EngineFact) => JobsViewEvidence | null;
  resolveJobsHeader?: (evidence: JobsViewEvidence | null, sources: SourceOutcome[]) => JobsHeaderPresentation | null;
  matchJobEntry?: (entry: JobEntry, body: ObservationBody) => boolean;
  renderJobExecutionTime?: (time: JobExecutionTime) => ReactNode | null;
  extractNativeFailures?: (snapshot: Pick<Snapshot, "observations">) => NativeFailureViewEvidence | null;
  fromNativeFailureFact?: (fact: EngineFact) => NativeFailureViewEvidence | null;
  matchNativeFailureRow?: (fact: EngineFact, position: number) => NativeFailureRowPresentation | null;
  extractActivityHistory?: (snapshot: Pick<Snapshot, "observations">) => ActivityHistory | null;
  extractSessionMemory?: (snapshot: Pick<Snapshot, "observations">) => SessionMemorySnapshot | null;
  hasTerminationHistory?: (snapshot: Pick<Snapshot, "observations">) => boolean;
  resolveNodeHealthSummary?: (snapshot: Pick<Snapshot, "observations" | "sources">) => "available" | "unavailable" | null;
};

const REGISTRY: Record<Engine, NativeEngineViews> = {
  mssql: mssqlViews,
  postgres: postgresViews,
  mysql: mysqlViews,
  yugabyte: yugabyteViews,
  clickhouse: clickhouseViews,
  sqlite: sqliteViews,
};

export const ALL_JOB_SOURCES: readonly string[] = ENGINES.flatMap((engine) => REGISTRY[engine].jobSources ?? []);

export function healthLeadPanelFor(engine?: Engine): ComponentType<{ snapshot: Snapshot }> | undefined {
  return engine ? REGISTRY[engine]?.HealthLeadPanel : undefined;
}

export function archivePanels(): [Engine, ComponentType<{ telemetry: WindowTelemetry }>][] {
  return ENGINES.flatMap((engine) => {
    const panel = REGISTRY[engine].ArchivePanel;
    return panel ? [[engine, panel] as [Engine, ComponentType<{ telemetry: WindowTelemetry }>]] : [];
  });
}

export function archiveLookupPanels(): [Engine, ComponentType<ArchiveLookupProps>][] {
  return ENGINES.flatMap((engine) => {
    const panel = REGISTRY[engine].ArchiveLookupPanel;
    return panel ? [[engine, panel] as [Engine, ComponentType<ArchiveLookupProps>]] : [];
  });
}

export function NativeQueryWork({ query, target }: { query: QueryStat; target: DatabaseIdentity | null }) {
  return <>{ENGINES.map((engine) => {
    const Panel = REGISTRY[engine].QueryWork;
    return Panel ? <Panel key={engine} query={query} target={target} /> : null;
  })}</>;
}

export function hasNativeOperationalHealth(report: Report): boolean {
  return ENGINES.some((engine) => REGISTRY[engine].hasOperationalHealth?.(report) === true);
}

export function NativeOperationalHealthLeadCards({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Cards = REGISTRY[engine].OperationalHealthLeadCards;
    return Cards ? <Cards key={engine} report={report} /> : null;
  })}</>;
}

export function NativeOperationalHealthCards({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Cards = REGISTRY[engine].OperationalHealthCards;
    return Cards ? <Cards key={engine} report={report} /> : null;
  })}</>;
}

export function NativeOperationalHealthDetails({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Details = REGISTRY[engine].OperationalHealthDetails;
    return Details ? <Details key={engine} report={report} /> : null;
  })}</>;
}

export function hasNativeInstanceResourceOriginals(snapshot: Snapshot): boolean {
  return ENGINES.some((engine) => REGISTRY[engine].hasInstanceResourceOriginals?.(snapshot) === true);
}

export function hasNativeHealthEvidence(report: Report): boolean {
  return ENGINES.some((engine) => REGISTRY[engine].hasHealthEvidence?.(report) === true);
}

export function hasNativeHealthReadIssue(report: Report): boolean {
  return ENGINES.some((engine) => REGISTRY[engine].hasHealthReadIssue?.(report) === true);
}

export function NativeHealthPanels({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Panels = REGISTRY[engine].HealthPanels;
    return Panels ? <Panels key={engine} report={report} /> : null;
  })}</>;
}

export function NativeSchemaTableHeaderPanels({ report, table, sourceState }: { report: Report; table: TableStat; sourceState: SourceState | null }) {
  const Panels = REGISTRY[report.snapshot.server.engine]?.SchemaTableHeaderPanels;
  return Panels ? <Panels report={report} table={table} sourceState={sourceState} /> : null;
}

export function NativeSchemaIndexRows({ report, index, sourceState }: { report: Report; index: IndexStat; sourceState: SourceState | null }) {
  const Rows = REGISTRY[report.snapshot.server.engine]?.SchemaIndexRows;
  return Rows ? <Rows report={report} index={index} sourceState={sourceState} /> : null;
}

export function extractNativeCleanupReads(snapshot: Pick<Snapshot, "observations">): CleanupSnapshot[] {
  return ENGINES.flatMap((engine) => REGISTRY[engine].extractCleanupReads?.(snapshot) ?? []);
}

export function matchNativeCleanupFact(body?: ObservationBody): { detail: ReactNode } | null {
  for (const engine of ENGINES) {
    const match = REGISTRY[engine].matchCleanupFact?.(body);
    if (match) return match;
  }
  return null;
}

export function extractNativeJobs(snapshot: Pick<Snapshot, "observations">): JobsViewEvidence | null {
  for (const engine of ENGINES) {
    const jobs = REGISTRY[engine].extractJobs?.(snapshot);
    if (jobs) return jobs;
  }
  return null;
}

export function fromNativeJobsFact(fact: EngineFact): JobsViewEvidence | null {
  return REGISTRY[fact.engine]?.fromJobsFact?.(fact) ?? null;
}

export function resolveNativeJobsHeader(evidence: JobsViewEvidence | null, sources: SourceOutcome[]): JobsHeaderPresentation {
  for (const engine of ENGINES) {
    const resolved = REGISTRY[engine].resolveJobsHeader?.(evidence, sources);
    if (resolved) return resolved;
  }
  return { source: ALL_JOB_SOURCES[0] ?? "", scope: t("ui.jobs.scope"), title: t("view.jobs.title") };
}

export function matchNativeJobEntry(entry: JobEntry, body: ObservationBody): boolean {
  return ENGINES.some((engine) => REGISTRY[engine].matchJobEntry?.(entry, body) === true);
}

export function renderNativeJobExecutionTime(time: JobExecutionTime): ReactNode | null {
  for (const engine of ENGINES) {
    const rendered = REGISTRY[engine].renderJobExecutionTime?.(time);
    if (rendered) return rendered;
  }
  return null;
}

export function extractNativeFailures(snapshot: Pick<Snapshot, "observations">): NativeFailureViewEvidence | null {
  for (const engine of ENGINES) {
    const failures = REGISTRY[engine].extractNativeFailures?.(snapshot);
    if (failures) return failures;
  }
  return null;
}

export function fromNativeFailureFact(fact: EngineFact): NativeFailureViewEvidence | null {
  return REGISTRY[fact.engine]?.fromNativeFailureFact?.(fact) ?? null;
}

export function matchNativeFailureRow(fact: EngineFact, position: number): NativeFailureRowPresentation | null {
  return REGISTRY[fact.engine]?.matchNativeFailureRow?.(fact, position) ?? null;
}

export function extractNativeActivityHistory(snapshot: Pick<Snapshot, "observations">): ActivityHistory | null {
  for (const engine of ENGINES) {
    const activity = REGISTRY[engine].extractActivityHistory?.(snapshot);
    if (activity) return activity;
  }
  return null;
}

export function extractNativeSessionMemory(snapshot: Pick<Snapshot, "observations">): SessionMemorySnapshot | null {
  for (const engine of ENGINES) {
    const memory = REGISTRY[engine].extractSessionMemory?.(snapshot);
    if (memory) return memory;
  }
  return null;
}

export function hasNativeTerminationHistory(snapshot: Pick<Snapshot, "observations">): boolean {
  return ENGINES.some((engine) => REGISTRY[engine].hasTerminationHistory?.(snapshot) === true);
}

export function resolveNativeNodeHealthSummary(snapshot: Pick<Snapshot, "observations" | "sources">): "available" | "unavailable" | null {
  for (const engine of ENGINES) {
    const resolved = REGISTRY[engine].resolveNodeHealthSummary?.(snapshot);
    if (resolved) return resolved;
  }
  return null;
}
