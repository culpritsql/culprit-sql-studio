import type { ComponentType, ReactNode } from "react";
import type { ArchiveLookupProps } from "../components/ProviderEvidencePanels";
import type { Engine } from "../gen/Engine";
import type { IndexStat } from "../gen/IndexStat";
import type { JobEntry } from "../gen/JobEntry";
import type { JobExecutionTime } from "../gen/JobExecutionTime";
import type { JobsSnapshot } from "../gen/JobsSnapshot";
import type { OperationalFact } from "../gen/OperationalFact";
import type { Report } from "../gen/Report";
import type { Snapshot } from "../gen/Snapshot";
import type { SourceOutcome } from "../gen/SourceOutcome";
import type { SourceState } from "../gen/SourceState";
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

export type JobsHeaderPresentation = {
  source: string;
  scope: string;
  title: string;
  windowNote?: ReactNode;
};

export type NativeEngineViews = {
  hasOperationalHealth?: (report: Report) => boolean;
  OperationalHealthCards?: ComponentType<{ report: Report }>;
  OperationalHealthDetails?: ComponentType<{ report: Report }>;
  hasInstanceResourceOriginals?: (snapshot: Snapshot) => boolean;
  hasHealthEvidence?: (report: Report) => boolean;
  hasHealthReadIssue?: (report: Report) => boolean;
  HealthLeadPanel?: ComponentType<{ snapshot: Snapshot }>;
  HealthPanels?: ComponentType<{ report: Report }>;
  ArchivePanel?: ComponentType<{ telemetry: WindowTelemetry }>;
  ArchiveLookupPanel?: ComponentType<ArchiveLookupProps>;
  SchemaTableHeaderPanels?: ComponentType<{ report: Report; table: TableStat; sourceState: SourceState | null }>;
  SchemaIndexRows?: ComponentType<{ report: Report; index: IndexStat; sourceState: SourceState | null }>;
  matchCleanupFact?: (fact?: OperationalFact) => { detail: ReactNode } | null;
  jobSources?: readonly string[];
  resolveJobsHeader?: (evidence: JobsSnapshot | null, sources: SourceOutcome[]) => JobsHeaderPresentation | null;
  matchJobEntry?: (entry: JobEntry, fact: OperationalFact) => boolean;
  renderJobExecutionTime?: (time: JobExecutionTime) => ReactNode | null;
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

export function hasNativeOperationalHealth(report: Report): boolean {
  return ENGINES.some((engine) => REGISTRY[engine].hasOperationalHealth?.(report) === true);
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

export function matchNativeCleanupFact(fact?: OperationalFact): { detail: ReactNode } | null {
  for (const engine of ENGINES) {
    const match = REGISTRY[engine].matchCleanupFact?.(fact);
    if (match) return match;
  }
  return null;
}

export function resolveNativeJobsHeader(evidence: JobsSnapshot | null, sources: SourceOutcome[]): JobsHeaderPresentation {
  for (const engine of ENGINES) {
    const resolved = REGISTRY[engine].resolveJobsHeader?.(evidence, sources);
    if (resolved) return resolved;
  }
  return { source: ALL_JOB_SOURCES[0] ?? "", scope: t("ui.jobs.scope"), title: t("view.jobs.title") };
}

export function matchNativeJobEntry(entry: JobEntry, fact: OperationalFact): boolean {
  return ENGINES.some((engine) => REGISTRY[engine].matchJobEntry?.(entry, fact) === true);
}

export function renderNativeJobExecutionTime(time: JobExecutionTime): ReactNode | null {
  for (const engine of ENGINES) {
    const rendered = REGISTRY[engine].renderJobExecutionTime?.(time);
    if (rendered) return rendered;
  }
  return null;
}
