import { sectionBody } from "../../lib/report-sections";
import type { IndexStat } from "../../gen/IndexStat";
import type { Report } from "../../gen/Report";
import type { SourceState } from "../../gen/SourceState";
import type { EnginePanels, SchemaTableProps } from "../engine-panels";
import { MSSQL_SECTIONS, MssqlHealthPanels } from "./HealthPanels";
import { FullText } from "./FullText";
import { CachedGrantStatement } from "./CachedGrantStatement";
import { CdcEnrollment } from "./CdcEnrollment";
import { ColumnstoreConfiguration } from "./ColumnstoreConfiguration";
import { FindingEvidence } from "./FindingEvidence";
import { compileHistory, tableFacts } from "./facts";
import { IndexConfiguration } from "./IndexConfiguration";
import { StorageConfiguration } from "./StorageConfiguration";
import { TableSignalFacts } from "./TableSignalFacts";
import { TemporalConfiguration } from "./TemporalConfiguration";

/** Only the properties that differ from an ordinary table, as tags beside its name. */
function MssqlTableTags({ report, table, sourceState }: SchemaTableProps) {
  const { snapshot } = report;
  const facts = tableFacts(table);
  const fullText = sectionBody(report, "native", "table_full_text");
  const fullTextEntries = fullText?.entries.filter((entry) => entry.schema === table.schema && entry.table === table.name) ?? [];
  const fullTextEntry = fullTextEntries.length === 1 ? fullTextEntries[0] : null;
  return <>
    <StorageConfiguration key={JSON.stringify(["storage", snapshot.id, table.schema, table.name, facts?.storage_configuration ?? null])} engine={snapshot.server.engine} table={table} sourceState={sourceState} />
    <TemporalConfiguration key={JSON.stringify(["temporal", snapshot.id, table.schema, table.name, facts?.temporal_configuration ?? null])} engine={snapshot.server.engine} table={table} sourceState={sourceState} report={sectionBody(report, "native", "table_temporal")} />
    <CdcEnrollment key={JSON.stringify(["cdc", snapshot.id, table.schema, table.name, facts?.tracked_by_cdc ?? null])} engine={snapshot.server.engine} table={table} sourceState={sourceState} />
    <IndexConfiguration report={report} table={table} />
    {fullText && fullTextEntry && facts?.full_text?.index && <FullText key={JSON.stringify(["full-text", snapshot.id, table.schema, table.name, facts?.full_text ?? null])} report={fullText} entry={fullTextEntry} />}
  </>;
}

function MssqlSchemaIndexRows({ report, index, sourceState }: { report: Report; index: IndexStat; sourceState: SourceState | null }) {
  return <>
    <ColumnstoreConfiguration engine={report.snapshot.server.engine} index={index} sourceState={sourceState} />
    <IndexConfiguration report={report} index={index} />
  </>;
}

export const panels = Object.freeze<EnginePanels>({
  StatementGrantPanel: CachedGrantStatement,
  FindingEvidence,
  compileHistory,
  SchemaTableFacts: TableSignalFacts,
  HealthPanels: MssqlHealthPanels,
  sectionGroups: MSSQL_SECTIONS,
  SchemaTableTags: MssqlTableTags,
  SchemaIndexRows: MssqlSchemaIndexRows,
});
