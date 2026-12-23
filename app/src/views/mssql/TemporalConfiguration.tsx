import type { Engine } from "../../gen/Engine";
import type { SourceState } from "../../gen/SourceState";
import type { TableStat } from "../../gen/TableStat";
import type { TableTemporalReport } from "../../gen/TableTemporalReport";
import { contextPreview } from "../../lib/context-preview";
import { t } from "../../lib/i18n";
import { tableFacts } from "./facts";
import { MssqlTableCatalog } from "./MssqlTableCatalog";

const MAX_FIELD_CHARACTERS = 160;
/** Native temporal_type: 1 is a history table, 2 a system-versioned table; 0 (or unknown) carries no tag. */
function temporalLabel(type: number | null | undefined): string | null {
  if (type === 2) return t("ui.table_tags.system_versioned");
  if (type === 1) return t("ui.table_tags.temporal_history");
  return null;
}

/** The report and selected table belong to this saved scan; no history-table or cross-capture name lookup occurs. */
export function TemporalConfiguration({ engine, sourceState, table, report }: {
  engine: Engine; sourceState: SourceState | null; table: TableStat; report: TableTemporalReport | null | undefined;
}) {
  const label = temporalLabel(tableFacts(table)?.temporal_configuration?.temporal_type);
  if (!report || !label || report.source_state !== sourceState) return null;
  const entries = report.entries.filter((entry) => entry.schema === table.schema && entry.table === table.name);
  const entry = entries.length === 1 ? entries[0] : null;
  if (!entry) return null;
  return <MssqlTableCatalog engine={engine} sourceState={sourceState} label={label} title={report.title} sourceQualifiedElsewhere>
    <dl>{entry.fields.map((field) => <div key={field.key}>
      <dt>{field.label}</dt>
      <dd><code>{contextPreview(field.text.replace(/\p{Cc}/gu, " "), MAX_FIELD_CHARACTERS).text}</code></dd>
    </div>)}</dl>
    <p className="muted">{report.qualification}</p>
    {report.limitations.map((limitation) => <p className="muted" key={limitation}>{limitation}</p>)}
  </MssqlTableCatalog>;
}
