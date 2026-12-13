import type { TableSignalProps, FindingEvidenceProps } from "../components/BeyondTime";
import type { ComponentType, ReactNode } from "react";
import type { ArchiveLookupProps } from "../components/ProviderEvidencePanels";
import type { ActivityHistory } from "../gen/ActivityHistory";
import type { CleanupSnapshot } from "../gen/CleanupSnapshot";
import type { DatabaseIdentity } from "../gen/DatabaseIdentity";
import type { DeadlockReport } from "../gen/DeadlockReport";
import type { Engine } from "../gen/Engine";
import type { IndexStat } from "../gen/IndexStat";
import type { ObservationBody } from "../gen/ObservationBody";
import type { Pressure } from "../gen/Pressure";
import type { QueryStat } from "../gen/QueryStat";
import type { Report } from "../gen/Report";
import type { SessionMemorySnapshot } from "../gen/SessionMemorySnapshot";
import type { Snapshot } from "../gen/Snapshot";
import type { SourceState } from "../gen/SourceState";
import type { StatementGrantReference } from "../gen/StatementGrantReference";
import type { TableStat } from "../gen/TableStat";
import type { WindowTelemetry } from "../gen/WindowTelemetry";
import { admitEngine, ENGINES } from "../lib/engines";
import { clickhouseViews } from "./clickhouse";
import { mssqlViews } from "./mssql";
import { mysqlViews } from "./mysql";
import { postgresViews } from "./postgres";
import { sqliteViews } from "./sqlite";
import { yugabyteViews } from "./yugabyte";

export type StatementGrantProps = { snapshot: Snapshot; reference: StatementGrantReference };

export type { TableSignalProps, FindingEvidenceProps } from "../components/BeyondTime";
export type HealthEvidenceSection = { hasEvidence: boolean; content: ReactNode };
export type InstanceHealthProps = { report: Report; pressure: Pressure | null; hasResourceOriginals: boolean };

type QueryCosts = Pick<QueryStat, "costs">;

type QueryExecutionWindow = { bytes_read: number; memory: number; p95: number | null };

export type NativeEngineViews = {
  waitHistoryReason?: (snapshot: Pick<Snapshot, "sources">) => string | undefined;
  hasOperationalHealth?: (report: Report) => boolean;
  OperationalHealthLeadCards?: ComponentType<{ report: Report }>;
  OperationalHealthCards?: ComponentType<{ report: Report }>;
  OperationalHealthDetails?: ComponentType<{ report: Report }>;
  hasInstanceResourceOriginals?: (snapshot: Snapshot) => boolean;
  hasHealthEvidence?: (report: Report) => boolean;
  hasHealthReadIssue?: (report: Report) => boolean;
  configuredLogRateHealth?: (report: Report) => HealthEvidenceSection;
  instanceHealth?: (props: InstanceHealthProps) => HealthEvidenceSection;
  HealthLeadPanel?: ComponentType<{ snapshot: Snapshot }>;
  HealthPanels?: ComponentType<{ report: Report }>;
  CountedDeadlockDetails?: ComponentType<{ report: DeadlockReport }>;
  ArchivePanel?: ComponentType<{ telemetry: WindowTelemetry }>;
  ArchiveLookupPanel?: ComponentType<ArchiveLookupProps>;
  QueryWork?: ComponentType<{ query: QueryStat; target: DatabaseIdentity | null }>;
  queryExecutionWindow?: (query: QueryCosts) => QueryExecutionWindow | null;
  queryStorageEntries?: (query: QueryCosts) => number | null;
  StatementGrantPanel?: ComponentType<StatementGrantProps>;
  FindingEvidence?: ComponentType<FindingEvidenceProps>;
  SchemaTableFacts?: ComponentType<TableSignalProps>;
  SchemaColumnStatistics?: ComponentType<TableSignalProps>;
  SchemaTableHeaderPanels?: ComponentType<{ report: Report; table: TableStat; sourceState: SourceState | null }>;
  SchemaIndexKeyDetail?: ComponentType<{ index: IndexStat }>;
  SchemaIndexRows?: ComponentType<{ report: Report; index: IndexStat; sourceState: SourceState | null }>;
  extractCleanupReads?: (snapshot: Pick<Snapshot, "observations">) => CleanupSnapshot[];
  matchCleanupFact?: (body?: ObservationBody) => { detail: ReactNode } | null;
  extractActivityHistory?: (snapshot: Pick<Snapshot, "observations">) => ActivityHistory | null;
  extractSessionMemory?: (snapshot: Pick<Snapshot, "observations">) => SessionMemorySnapshot | null;
  hasTerminationHistory?: (snapshot: Pick<Snapshot, "server" | "observations" | "sources">) => boolean;
  resolveNodeHealthSummary?: (snapshot: Pick<Snapshot, "server" | "observations" | "sources">) => "available" | "unavailable" | null;
};

const PANELS: Partial<Record<Engine, Readonly<NativeEngineViews>>> = {
  mssql: mssqlViews,
  postgres: postgresViews,
  mysql: mysqlViews,
  yugabyte: yugabyteViews,
  clickhouse: clickhouseViews,
  sqlite: sqliteViews,
};
for (const panels of Object.values(PANELS)) Object.freeze(panels);
const EMPTY_VIEWS: Readonly<NativeEngineViews> = Object.freeze({});

/** Admission supplies complete facts. An admitted engine can have no desktop panels. */
export function engineViews(engine: Engine): Readonly<NativeEngineViews> | undefined {
  if (!admitEngine(engine)) return undefined;
  return Object.hasOwn(PANELS, engine) ? PANELS[engine] : EMPTY_VIEWS;
}

export function healthLeadPanelFor(engine?: Engine): ComponentType<{ snapshot: Snapshot }> | undefined {
  return engine ? engineViews(engine)?.HealthLeadPanel : undefined;
}

export function archivePanels(): [Engine, ComponentType<{ telemetry: WindowTelemetry }>][] {
  return ENGINES.flatMap((engine) => {
    const panel = engineViews(engine)?.ArchivePanel;
    return panel ? [[engine, panel] as [Engine, ComponentType<{ telemetry: WindowTelemetry }>]] : [];
  });
}

export function archiveLookupPanels(): [Engine, ComponentType<ArchiveLookupProps>][] {
  return ENGINES.flatMap((engine) => {
    const panel = engineViews(engine)?.ArchiveLookupPanel;
    return panel ? [[engine, panel] as [Engine, ComponentType<ArchiveLookupProps>]] : [];
  });
}

export function NativeQueryWork({ query, target }: { query: QueryStat; target: DatabaseIdentity | null }) {
  return <>{ENGINES.map((engine) => {
    const Panel = engineViews(engine)?.QueryWork;
    return Panel ? <Panel key={engine} query={query} target={target} /> : null;
  })}</>;
}

// Query measurements follow the source of the observed costs, independent of the current connection.
export function queryExecutionWindow(query: QueryCosts): QueryExecutionWindow | null {
  for (const engine of ENGINES) {
    const window = engineViews(engine)?.queryExecutionWindow?.(query);
    if (window != null) return window;
  }
  return null;
}

export function queryStorageEntries(query: QueryCosts): number | null {
  for (const engine of ENGINES) {
    const entries = engineViews(engine)?.queryStorageEntries?.(query);
    if (entries != null) return entries;
  }
  return null;
}

export function hasNativeOperationalHealth(report: Report): boolean {
  return ENGINES.some((engine) => engineViews(engine)?.hasOperationalHealth?.(report) === true);
}

export function NativeOperationalHealthLeadCards({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Cards = engineViews(engine)?.OperationalHealthLeadCards;
    return Cards ? <Cards key={engine} report={report} /> : null;
  })}</>;
}

export function NativeOperationalHealthCards({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Cards = engineViews(engine)?.OperationalHealthCards;
    return Cards ? <Cards key={engine} report={report} /> : null;
  })}</>;
}

export function NativeOperationalHealthDetails({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Details = engineViews(engine)?.OperationalHealthDetails;
    return Details ? <Details key={engine} report={report} /> : null;
  })}</>;
}

export function hasNativeInstanceResourceOriginals(snapshot: Snapshot): boolean {
  return ENGINES.some((engine) => engineViews(engine)?.hasInstanceResourceOriginals?.(snapshot) === true);
}

export function hasNativeHealthEvidence(report: Report): boolean {
  return ENGINES.some((engine) => engineViews(engine)?.hasHealthEvidence?.(report) === true);
}

export function hasNativeHealthReadIssue(report: Report): boolean {
  return ENGINES.some((engine) => engineViews(engine)?.hasHealthReadIssue?.(report) === true);
}

export function NativeHealthPanels({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Panels = engineViews(engine)?.HealthPanels;
    return Panels ? <Panels key={engine} report={report} /> : null;
  })}</>;
}

export function NativeSchemaTableHeaderPanels({ report, table, sourceState }: { report: Report; table: TableStat; sourceState: SourceState | null }) {
  const Panels = engineViews(report.snapshot.server.engine)?.SchemaTableHeaderPanels;
  return Panels ? <Panels report={report} table={table} sourceState={sourceState} /> : null;
}

export function NativeSchemaIndexRows({ report, index, sourceState }: { report: Report; index: IndexStat; sourceState: SourceState | null }) {
  const Rows = engineViews(report.snapshot.server.engine)?.SchemaIndexRows;
  return Rows ? <Rows report={report} index={index} sourceState={sourceState} /> : null;
}

export function extractNativeCleanupReads(snapshot: Pick<Snapshot, "observations">): CleanupSnapshot[] {
  return ENGINES.flatMap((engine) => engineViews(engine)?.extractCleanupReads?.(snapshot) ?? []);
}

export function matchNativeCleanupFact(body?: ObservationBody): { detail: ReactNode } | null {
  for (const engine of ENGINES) {
    const match = engineViews(engine)?.matchCleanupFact?.(body);
    if (match) return match;
  }
  return null;
}

export function extractNativeActivityHistory(snapshot: Pick<Snapshot, "observations">): ActivityHistory | null {
  for (const engine of ENGINES) {
    const activity = engineViews(engine)?.extractActivityHistory?.(snapshot);
    if (activity) return activity;
  }
  return null;
}

export function extractNativeSessionMemory(snapshot: Pick<Snapshot, "observations">): SessionMemorySnapshot | null {
  for (const engine of ENGINES) {
    const memory = engineViews(engine)?.extractSessionMemory?.(snapshot);
    if (memory) return memory;
  }
  return null;
}

export function hasNativeTerminationHistory(snapshot: Pick<Snapshot, "server" | "observations" | "sources">): boolean {
  return snapshot.server ? engineViews(snapshot.server.engine)?.hasTerminationHistory?.(snapshot) ?? false : false;
}

export function resolveNativeNodeHealthSummary(snapshot: Pick<Snapshot, "server" | "observations" | "sources">): "available" | "unavailable" | null {
  return snapshot.server ? engineViews(snapshot.server.engine)?.resolveNodeHealthSummary?.(snapshot) ?? null : null;
}

export function CachedGrantStatement(props: StatementGrantProps) {
  const Panel = engineViews(props.snapshot.server.engine)?.StatementGrantPanel;
  return Panel ? <Panel {...props} /> : null;
}
