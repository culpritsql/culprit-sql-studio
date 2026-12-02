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
import type { Finding } from "../gen/Finding";
import type { IndexStat } from "../gen/IndexStat";
import type { JobEntry } from "../gen/JobEntry";
import type { JobExecutionTime } from "../gen/JobExecutionTime";
import type { NativeReadContext } from "../gen/NativeReadContext";
import type { Observation } from "../gen/Observation";
import type { ObservationBody } from "../gen/ObservationBody";
import type { Pressure } from "../gen/Pressure";
import type { QueryStat } from "../gen/QueryStat";
import type { Report } from "../gen/Report";
import type { SessionMemorySnapshot } from "../gen/SessionMemorySnapshot";
import type { SharedResourceIdentity } from "../gen/SharedResourceIdentity";
import type { Snapshot } from "../gen/Snapshot";
import type { SourceOutcome } from "../gen/SourceOutcome";
import type { SourceState } from "../gen/SourceState";
import type { StateSourceCoverage } from "../gen/StateSourceCoverage";
import type { StatementGrantReference } from "../gen/StatementGrantReference";
import type { TableStat } from "../gen/TableStat";
import type { WindowTelemetry } from "../gen/WindowTelemetry";
import { databaseProduct, ENGINES } from "../lib/engines";
import { key } from "../lib/i18n";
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

export type StatementGrantProps = { snapshot: Snapshot; reference: StatementGrantReference };

export type TableSignalProps = { report: Report; table: TableStat };
export type FindingEvidenceProps = { report: Report; finding: Finding };
export type HealthEvidenceSection = { hasEvidence: boolean; content: ReactNode };
export type InstanceHealthProps = { report: Report; pressure: Pressure | null; hasResourceOriginals: boolean };

type QueryCosts = Pick<QueryStat, "costs">;

type QueryExecutionWindow = { bytes_read: number; memory: number; p95: number | null };

export type NativeEngineViews = {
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

export function engineUi(engine: Engine): EngineUi | undefined {
  return Object.hasOwn(REGISTRY, engine) ? REGISTRY[engine] : undefined;
}

export function jobSources(): readonly string[] {
  return ENGINES.flatMap((engine) => engineUi(engine)?.views.jobSources ?? []);
}

export function healthLeadPanelFor(engine?: Engine): ComponentType<{ snapshot: Snapshot }> | undefined {
  return engine ? engineUi(engine)?.views.HealthLeadPanel : undefined;
}

export function archivePanels(): [Engine, ComponentType<{ telemetry: WindowTelemetry }>][] {
  return ENGINES.flatMap((engine) => {
    const panel = engineUi(engine)?.views.ArchivePanel;
    return panel ? [[engine, panel] as [Engine, ComponentType<{ telemetry: WindowTelemetry }>]] : [];
  });
}

export function archiveLookupPanels(): [Engine, ComponentType<ArchiveLookupProps>][] {
  return ENGINES.flatMap((engine) => {
    const panel = engineUi(engine)?.views.ArchiveLookupPanel;
    return panel ? [[engine, panel] as [Engine, ComponentType<ArchiveLookupProps>]] : [];
  });
}

export function NativeQueryWork({ query, target }: { query: QueryStat; target: DatabaseIdentity | null }) {
  return <>{ENGINES.map((engine) => {
    const Panel = engineUi(engine)?.views.QueryWork;
    return Panel ? <Panel key={engine} query={query} target={target} /> : null;
  })}</>;
}

// Query measurements follow the source of the observed costs, independent of the current connection.
export function queryExecutionWindow(query: QueryCosts): QueryExecutionWindow | null {
  for (const engine of ENGINES) {
    const window = engineUi(engine)?.views.queryExecutionWindow?.(query);
    if (window != null) return window;
  }
  return null;
}

export function queryStorageEntries(query: QueryCosts): number | null {
  for (const engine of ENGINES) {
    const entries = engineUi(engine)?.views.queryStorageEntries?.(query);
    if (entries != null) return entries;
  }
  return null;
}

export function hasNativeOperationalHealth(report: Report): boolean {
  return ENGINES.some((engine) => engineUi(engine)?.views.hasOperationalHealth?.(report) === true);
}

export function NativeOperationalHealthLeadCards({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Cards = engineUi(engine)?.views.OperationalHealthLeadCards;
    return Cards ? <Cards key={engine} report={report} /> : null;
  })}</>;
}

export function NativeOperationalHealthCards({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Cards = engineUi(engine)?.views.OperationalHealthCards;
    return Cards ? <Cards key={engine} report={report} /> : null;
  })}</>;
}

export function NativeOperationalHealthDetails({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Details = engineUi(engine)?.views.OperationalHealthDetails;
    return Details ? <Details key={engine} report={report} /> : null;
  })}</>;
}

export function hasNativeInstanceResourceOriginals(snapshot: Snapshot): boolean {
  return ENGINES.some((engine) => engineUi(engine)?.views.hasInstanceResourceOriginals?.(snapshot) === true);
}

export function hasNativeHealthEvidence(report: Report): boolean {
  return ENGINES.some((engine) => engineUi(engine)?.views.hasHealthEvidence?.(report) === true);
}

export function hasNativeHealthReadIssue(report: Report): boolean {
  return ENGINES.some((engine) => engineUi(engine)?.views.hasHealthReadIssue?.(report) === true);
}

export function NativeHealthPanels({ report }: { report: Report }) {
  return <>{ENGINES.map((engine) => {
    const Panels = engineUi(engine)?.views.HealthPanels;
    return Panels ? <Panels key={engine} report={report} /> : null;
  })}</>;
}

export function NativeSchemaTableHeaderPanels({ report, table, sourceState }: { report: Report; table: TableStat; sourceState: SourceState | null }) {
  const Panels = engineUi(report.snapshot.server.engine)?.views.SchemaTableHeaderPanels;
  return Panels ? <Panels report={report} table={table} sourceState={sourceState} /> : null;
}

export function NativeSchemaIndexRows({ report, index, sourceState }: { report: Report; index: IndexStat; sourceState: SourceState | null }) {
  const Rows = engineUi(report.snapshot.server.engine)?.views.SchemaIndexRows;
  return Rows ? <Rows report={report} index={index} sourceState={sourceState} /> : null;
}

export function extractNativeCleanupReads(snapshot: Pick<Snapshot, "observations">): CleanupSnapshot[] {
  return ENGINES.flatMap((engine) => engineUi(engine)?.views.extractCleanupReads?.(snapshot) ?? []);
}

export function matchNativeCleanupFact(body?: ObservationBody): { detail: ReactNode } | null {
  for (const engine of ENGINES) {
    const match = engineUi(engine)?.views.matchCleanupFact?.(body);
    if (match) return match;
  }
  return null;
}

export function extractNativeJobs(snapshot: Pick<Snapshot, "observations">): JobsViewEvidence | null {
  for (const engine of ENGINES) {
    const jobs = engineUi(engine)?.views.extractJobs?.(snapshot);
    if (jobs) return jobs;
  }
  return null;
}

export function fromNativeJobsFact(fact: EngineFact): JobsViewEvidence | null {
  return engineUi(fact.engine)?.views.fromJobsFact?.(fact) ?? null;
}

export function resolveNativeJobsHeader(evidence: JobsViewEvidence | null, sources: SourceOutcome[]): JobsHeaderPresentation | null {
  for (const engine of ENGINES) {
    const resolved = engineUi(engine)?.views.resolveJobsHeader?.(evidence, sources);
    if (resolved) return resolved;
  }
  return null;
}

export function matchNativeJobEntry(entry: JobEntry, body: ObservationBody): boolean {
  return ENGINES.some((engine) => engineUi(engine)?.views.matchJobEntry?.(entry, body) === true);
}

export function renderNativeJobExecutionTime(time: JobExecutionTime): ReactNode | null {
  for (const engine of ENGINES) {
    const rendered = engineUi(engine)?.views.renderJobExecutionTime?.(time);
    if (rendered) return rendered;
  }
  return null;
}

export function extractNativeFailures(snapshot: Pick<Snapshot, "observations">): NativeFailureViewEvidence | null {
  for (const engine of ENGINES) {
    const failures = engineUi(engine)?.views.extractNativeFailures?.(snapshot);
    if (failures) return failures;
  }
  return null;
}

export function fromNativeFailureFact(fact: EngineFact): NativeFailureViewEvidence | null {
  return engineUi(fact.engine)?.views.fromNativeFailureFact?.(fact) ?? null;
}

export function matchNativeFailureRow(fact: EngineFact, position: number): NativeFailureRowPresentation | null {
  return engineUi(fact.engine)?.views.matchNativeFailureRow?.(fact, position) ?? null;
}

export function extractNativeActivityHistory(snapshot: Pick<Snapshot, "observations">): ActivityHistory | null {
  for (const engine of ENGINES) {
    const activity = engineUi(engine)?.views.extractActivityHistory?.(snapshot);
    if (activity) return activity;
  }
  return null;
}

export function extractNativeSessionMemory(snapshot: Pick<Snapshot, "observations">): SessionMemorySnapshot | null {
  for (const engine of ENGINES) {
    const memory = engineUi(engine)?.views.extractSessionMemory?.(snapshot);
    if (memory) return memory;
  }
  return null;
}

export function hasNativeTerminationHistory(snapshot: Pick<Snapshot, "observations">): boolean {
  return ENGINES.some((engine) => engineUi(engine)?.views.hasTerminationHistory?.(snapshot) === true);
}

export function resolveNativeNodeHealthSummary(snapshot: Pick<Snapshot, "observations" | "sources">): "available" | "unavailable" | null {
  for (const engine of ENGINES) {
    const resolved = engineUi(engine)?.views.resolveNodeHealthSummary?.(snapshot);
    if (resolved) return resolved;
  }
  return null;
}
