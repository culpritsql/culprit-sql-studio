import type { QueryStat } from "../lib/report-workload";
import type { TableSignalProps, FindingEvidenceProps } from "../components/BeyondTime";
import type { ComponentType, ReactNode } from "react";
import type { ArchiveLookupProps } from "../components/ProviderEvidencePanels";
import type { HealthPanelsProps, SectionGroups } from "../components/health-groups";
import type { DatabaseIdentity } from "../gen/DatabaseIdentity";
import type { DeadlockReport } from "../gen/DeadlockReport";
import type { CompileHistory } from "../gen/CompileHistory";
import type { Engine } from "../gen/Engine";
import type { IndexStat } from "../gen/IndexStat";
import type { OriginalRow } from "../gen/OriginalRow";
import type { Report } from "../gen/Report";
import type { Snapshot } from "../gen/Snapshot";
import type { SourceState } from "../gen/SourceState";
import type { TableStat } from "../gen/TableStat";
import type { WindowTelemetry } from "../gen/WindowTelemetry";
import { admitEngine, ENGINES } from "../lib/engines";
import type { EngineAdapters } from "../lib/engine-adapters";
import * as registry from "./engine-registry";

export type OriginalRowProps = { snapshot: Snapshot; reference: OriginalRow };
export type SchemaTableProps = { report: Report; table: TableStat; sourceState: SourceState | null };

export type EnginePanels = {
  OperationalHealthCards?: ComponentType<{ report: Report }>;
  OperationalHealthDetails?: ComponentType<{ report: Report }>;
  HealthLeadPanel?: ComponentType<{ snapshot: Snapshot }>;
  /** An engine's own Health rows, asked for one question at a time; each row sits under exactly one. */
  HealthPanels?: ComponentType<HealthPanelsProps>;
  /** Where the engine's sections of labels and values sit in Health. They need no component. */
  sectionGroups?: SectionGroups;
  CountedDeadlockDetails?: ComponentType<{ report: DeadlockReport }>;
  ArchivePanel?: ComponentType<{ telemetry: WindowTelemetry }>;
  ArchiveLookupPanel?: ComponentType<ArchiveLookupProps>;
  QueryWork?: ComponentType<{ query: QueryStat; target: DatabaseIdentity | null }>;
  /** What the engine counted about compiling a statement, for the shared table of its costs. */
  compileHistory?: (query: QueryStat) => CompileHistory | undefined;
  /** What the row that a finding judged has beyond the finding. */
  OriginalRowPanel?: ComponentType<OriginalRowProps>;
  FindingEvidence?: ComponentType<FindingEvidenceProps>;
  schemaTableHeading?: (table: TableStat) => { badge: string | null; counts: ReactNode };
  SchemaTableFacts?: ComponentType<TableSignalProps>;
  SchemaColumnStatistics?: ComponentType<TableSignalProps>;
  /** Table properties worth knowing, as tags beside the table's name that open their details. */
  SchemaTableTags?: ComponentType<SchemaTableProps>;
  /** Wider table context under the header's facts (a hypertable's chunks). */
  SchemaTableHeaderPanels?: ComponentType<SchemaTableProps>;
  SchemaIndexKeyDetail?: ComponentType<{ index: IndexStat }>;
  SchemaIndexRows?: ComponentType<{ report: Report; index: IndexStat; sourceState: SourceState | null }>;
};

const panels: EngineAdapters<Readonly<EnginePanels>> = registry;
const EMPTY_PANELS: Readonly<EnginePanels> = Object.freeze({});

/** A complete generated profile may have no desktop panels. */
export function enginePanels(engine: Engine): Readonly<EnginePanels> | undefined {
  if (!admitEngine(engine)) return undefined;
  return Object.hasOwn(panels, engine) ? panels[engine] : EMPTY_PANELS;
}

export function healthLeadPanelFor(engine?: Engine): ComponentType<{ snapshot: Snapshot }> | undefined {
  return engine ? enginePanels(engine)?.HealthLeadPanel : undefined;
}

function collectPanels<Props>(select: (panels: EnginePanels) => ComponentType<Props> | undefined) {
  const found: [Engine, ComponentType<Props>][] = [];
  for (const engine of ENGINES) {
    const panels = enginePanels(engine);
    const panel = panels && select(panels);
    if (panel) found.push([engine, panel]);
  }
  return found;
}

export function archivePanels() {
  return collectPanels((panels) => panels.ArchivePanel);
}

export function archiveLookupPanels() {
  return collectPanels((panels) => panels.ArchiveLookupPanel);
}

export function NativeQueryWork({ query, target }: { query: QueryStat; target: DatabaseIdentity | null }) {
  return <>{ENGINES.map((engine) => {
    const Panel = enginePanels(engine)?.QueryWork;
    return Panel ? <Panel key={engine} query={query} target={target} /> : null;
  })}</>;
}

export function nativeCompileHistory(report: Report, query: QueryStat): CompileHistory | undefined {
  const owner = report.snapshot.server?.engine;
  return owner ? enginePanels(owner)?.compileHistory?.(query) : undefined;
}

function reportPanels(report: Report, slot: "OperationalHealthCards" | "OperationalHealthDetails") {
  const owner = report.snapshot.server?.engine;
  const Panel = owner ? enginePanels(owner)?.[slot] : undefined;
  return Panel ? <Panel report={report} /> : null;
}

export function NativeOperationalHealthCards({ report }: { report: Report }) {
  return reportPanels(report, "OperationalHealthCards");
}

export function NativeOperationalHealthDetails({ report }: { report: Report }) {
  return reportPanels(report, "OperationalHealthDetails");
}

export function NativeHealthPanels({ report, group }: HealthPanelsProps) {
  const owner = report.snapshot.server?.engine;
  const Panel = owner ? enginePanels(owner)?.HealthPanels : undefined;
  return Panel ? <Panel report={report} group={group} /> : null;
}

export function NativeSchemaTableTags({ report, table, sourceState }: SchemaTableProps) {
  const Tags = enginePanels(report.snapshot.server.engine)?.SchemaTableTags;
  return Tags ? <Tags report={report} table={table} sourceState={sourceState} /> : null;
}

export function NativeSchemaTableHeaderPanels({ report, table, sourceState }: SchemaTableProps) {
  const Panels = enginePanels(report.snapshot.server.engine)?.SchemaTableHeaderPanels;
  return Panels ? <Panels report={report} table={table} sourceState={sourceState} /> : null;
}

export function NativeSchemaIndexRows({ report, index, sourceState }: { report: Report; index: IndexStat; sourceState: SourceState | null }) {
  const Rows = enginePanels(report.snapshot.server.engine)?.SchemaIndexRows;
  return Rows ? <Rows report={report} index={index} sourceState={sourceState} /> : null;
}

export function OriginalRowEvidence(props: OriginalRowProps) {
  const Panel = enginePanels(props.snapshot.server.engine)?.OriginalRowPanel;
  return Panel ? <Panel {...props} /> : null;
}
