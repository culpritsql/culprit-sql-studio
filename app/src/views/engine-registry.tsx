import type { Capability } from "../gen/Capability";
import type { TableSignalProps, FindingEvidenceProps } from "../components/BeyondTime";
import type { JobsViewEvidence, JobsHeaderPresentation } from "../components/Jobs";
import type { NativeFailureViewEvidence, NativeFailureRowPresentation } from "../components/RetainedNativeFailures";
import type { SQLDialect } from "@codemirror/lang-sql";
import type { ComponentType, ReactNode } from "react";
import type { ArchiveLookupProps } from "../components/ProviderEvidencePanels";
import type { ActivityHistory } from "../gen/ActivityHistory";
import type { CleanupSnapshot } from "../gen/CleanupSnapshot";
import type { DatabaseIdentity } from "../gen/DatabaseIdentity";
import type { DatabaseProduct } from "../gen/DatabaseProduct";
import type { DeadlockReport } from "../gen/DeadlockReport";
import type { Engine } from "../gen/Engine";
import type { EngineFact } from "../gen/EngineFact";
import type { IndexStat } from "../gen/IndexStat";
import type { JobEntry } from "../gen/JobEntry";
import type { JobExecutionTime } from "../gen/JobExecutionTime";
import type { ObservationBody } from "../gen/ObservationBody";
import type { Pressure } from "../gen/Pressure";
import type { QueryStat } from "../gen/QueryStat";
import type { Report } from "../gen/Report";
import type { SessionMemorySnapshot } from "../gen/SessionMemorySnapshot";
import type { Snapshot } from "../gen/Snapshot";
import type { SourceOutcome } from "../gen/SourceOutcome";
import type { SourceState } from "../gen/SourceState";
import type { StatementGrantReference } from "../gen/StatementGrantReference";
import type { TableStat } from "../gen/TableStat";
import type { WindowTelemetry } from "../gen/WindowTelemetry";
import { admitEngine, databaseProduct, ENGINES } from "../lib/engines";
import { key } from "../lib/i18n";
import { clickhouseViews } from "./clickhouse";
import { mssqlViews } from "./mssql";
import { mysqlViews } from "./mysql";
import { postgresViews } from "./postgres";
import { sqliteViews } from "./sqlite";
import { yugabyteViews } from "./yugabyte";

export type { JobsViewEvidence, JobsHeaderPresentation } from "../components/Jobs";
export type { NativeFailureViewEvidence, NativeFailureRowPresentation } from "../components/RetainedNativeFailures";

export type StatementGrantProps = { snapshot: Snapshot; reference: StatementGrantReference };

export type { TableSignalProps, FindingEvidenceProps } from "../components/BeyondTime";
export type HealthEvidenceSection = { hasEvidence: boolean; content: ReactNode };
export type InstanceHealthProps = { report: Report; pressure: Pressure | null; hasResourceOriginals: boolean };

type QueryCosts = Pick<QueryStat, "costs">;

type QueryExecutionWindow = { bytes_read: number; memory: number; p95: number | null };

export type NativeEngineViews = {
  matchesPlanPaste?: (text: string) => boolean;
  defaultSchema?: string;
  workloadReadNote?: (capability: Capability) => string | undefined;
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

type EngineUi = Readonly<{
  views: Readonly<NativeEngineViews>;
  logo: string;
  productLogos?: Readonly<Partial<Record<DatabaseProduct, string>>>;
  editor: (languages: typeof import("@codemirror/lang-sql"), product?: string | null) => SQLDialect;
  fileSecurityNotice?: string;
}>;

/** MariaDB is a product of the MySQL provider and uses its own CodeMirror language. */
export function isMariadb(engine: Engine, product?: string | null): boolean {
  return databaseProduct(engine, product) === "mariadb";
}

// Vite resolves these assets in the browser. Node-side evidence fixtures can also import the registry.
function asset(url: URL): string {
  return url.protocol === "file:" ? decodeURIComponent(url.pathname) : url.href;
}

const REGISTRY: Partial<Record<Engine, EngineUi>> = {
  mssql: { views: mssqlViews, logo: asset(new URL("../../../assets/providers/mssql.svg", import.meta.url)), editor: (languages) => languages.MSSQL },
  postgres: {
    views: postgresViews, logo: asset(new URL("../../../assets/providers/postgres.svg", import.meta.url)), productLogos: { timescale: asset(new URL("../../../assets/providers/timescale.svg", import.meta.url)) }, editor: (languages) => languages.PostgreSQL,
  },
  mysql: {
    views: mysqlViews, logo: asset(new URL("../../../assets/providers/mysql.svg", import.meta.url)), productLogos: { mariadb: asset(new URL("../../../assets/providers/mariadb.svg", import.meta.url)) },
    editor: (languages, product) => isMariadb("mysql", product) ? languages.MariaSQL : languages.MySQL,
  },
  yugabyte: { views: yugabyteViews, logo: asset(new URL("../../../assets/providers/yugabyte.svg", import.meta.url)), editor: (languages) => languages.PostgreSQL },
  clickhouse: { views: clickhouseViews, logo: asset(new URL("../../../assets/providers/clickhouse.svg", import.meta.url)), editor: (languages) => languages.StandardSQL },
  sqlite: { views: sqliteViews, logo: asset(new URL("../../../assets/providers/sqlite.svg", import.meta.url)), editor: (languages) => languages.SQLite, fileSecurityNotice: key("ui.connection_security.sqlite") },
};

for (const registration of Object.values(REGISTRY)) {
  Object.freeze(registration.views.jobSources);
  Object.freeze(registration.views);
  Object.freeze(registration.productLogos);
  Object.freeze(registration);
}

function registeredUi(engine: Engine): EngineUi | undefined {
  return Object.hasOwn(REGISTRY, engine) ? REGISTRY[engine] : undefined;
}

export function engineUi(engine: Engine): EngineUi | undefined {
  return admitEngine(engine) ? registeredUi(engine) : undefined;
}

const EMPTY_VIEWS: Readonly<NativeEngineViews> = Object.freeze({});

/** Admission supplies complete facts. An admitted engine can have no desktop panels. */
export function engineViews(engine: Engine): Readonly<NativeEngineViews> | undefined {
  return admitEngine(engine) ? registeredUi(engine)?.views ?? EMPTY_VIEWS : undefined;
}

export function engineBadgeLogo(engine: Engine, product: DatabaseProduct): string | undefined {
  const ui = engineUi(engine);
  return ui?.productLogos?.[product] ?? ui?.logo;
}

/** A clipboard hint only. The admitted parser still decides whether the text is a plan. */
export function looksLikePlan(text: string): boolean {
  const trimmed = text.trimStart();
  return ENGINES.some((engine) => engineViews(engine)?.matchesPlanPaste?.(trimmed) === true);
}

export function workloadReadNote(capability: Capability | null | undefined): string | undefined {
  if (!capability) return undefined;
  for (const engine of ENGINES) {
    const note = engineViews(engine)?.workloadReadNote?.(capability);
    if (note !== undefined) return note;
  }
  return undefined;
}

export function jobSources(): readonly string[] {
  return ENGINES.flatMap((engine) => engineViews(engine)?.jobSources ?? []);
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

export function extractNativeJobs(snapshot: Pick<Snapshot, "observations">): JobsViewEvidence | null {
  for (const engine of ENGINES) {
    const jobs = engineViews(engine)?.extractJobs?.(snapshot);
    if (jobs) return jobs;
  }
  return null;
}

export function fromNativeJobsFact(fact: EngineFact): JobsViewEvidence | null {
  return engineViews(fact.engine)?.fromJobsFact?.(fact) ?? null;
}

export function resolveNativeJobsHeader(evidence: JobsViewEvidence | null, sources: SourceOutcome[]): JobsHeaderPresentation | null {
  for (const engine of ENGINES) {
    const resolved = engineViews(engine)?.resolveJobsHeader?.(evidence, sources);
    if (resolved) return resolved;
  }
  return null;
}

export function matchNativeJobEntry(entry: JobEntry, body: ObservationBody): boolean {
  return ENGINES.some((engine) => engineViews(engine)?.matchJobEntry?.(entry, body) === true);
}

export function renderNativeJobExecutionTime(time: JobExecutionTime): ReactNode | null {
  for (const engine of ENGINES) {
    const rendered = engineViews(engine)?.renderJobExecutionTime?.(time);
    if (rendered) return rendered;
  }
  return null;
}

export function extractNativeFailures(snapshot: Pick<Snapshot, "observations">): NativeFailureViewEvidence | null {
  for (const engine of ENGINES) {
    const failures = engineViews(engine)?.extractNativeFailures?.(snapshot);
    if (failures) return failures;
  }
  return null;
}

export function fromNativeFailureFact(fact: EngineFact): NativeFailureViewEvidence | null {
  return engineViews(fact.engine)?.fromNativeFailureFact?.(fact) ?? null;
}

export function matchNativeFailureRow(fact: EngineFact, position: number): NativeFailureRowPresentation | null {
  return engineViews(fact.engine)?.matchNativeFailureRow?.(fact, position) ?? null;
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

export function hasNativeTerminationHistory(snapshot: Pick<Snapshot, "observations">): boolean {
  return ENGINES.some((engine) => engineViews(engine)?.hasTerminationHistory?.(snapshot) === true);
}

export function resolveNativeNodeHealthSummary(snapshot: Pick<Snapshot, "observations" | "sources">): "available" | "unavailable" | null {
  for (const engine of ENGINES) {
    const resolved = engineViews(engine)?.resolveNodeHealthSummary?.(snapshot);
    if (resolved) return resolved;
  }
  return null;
}

export function CachedGrantStatement(props: StatementGrantProps) {
  const Panel = engineViews(props.snapshot.server.engine)?.StatementGrantPanel;
  return Panel ? <Panel {...props} /> : null;
}
