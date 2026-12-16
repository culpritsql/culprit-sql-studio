import { TagDetails } from "../../components/ui/TagDetails";
import type { TableFullTextEntry } from "../../gen/TableFullTextEntry";
import type { TableFullTextReport } from "../../gen/TableFullTextReport";
import { t } from "../../lib/i18n";

/** A table with a full-text index gets a header tag; only the generated catalog explanation is rendered inside. */
export function FullText({ report, entry }: { report: TableFullTextReport; entry: TableFullTextEntry }) {
  return <TagDetails label={t("ui.table_tags.full_text")} title={report.title}>
    <p>{entry.summary}</p>
    <dl>{entry.metrics.map((metric) => <div key={metric.key}><dt>{metric.label}</dt><dd>{metric.text}</dd></div>)}</dl>
    {report.limitations.map((limitation, index) => <p key={index} className="muted">{limitation}</p>)}
    <p className="muted">{entry.qualification}</p>
    <p className="muted">{entry.verify}</p>
  </TagDetails>;
}
