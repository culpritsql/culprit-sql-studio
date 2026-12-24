import { sectionBody } from "../../lib/report-sections";
import { TagDetails } from "../../components/ui/TagDetails";
import { t } from "../../lib/i18n";
import { indexFacts, tableFacts } from "./facts";
import { IndexConfigurationDetails, IndexConfigurationFields } from "./IndexConfigurations";
import type { IndexStat } from "../../gen/IndexStat";
import type { Report } from "../../gen/Report";
import type { TableStat } from "../../gen/TableStat";

/** Current report entries match the embedded native owner, never a historical capture with similar labels. */
export function IndexConfiguration({ report, index, table }: { report: Report; index?: IndexStat; table?: TableStat }) {
  const native = indexFacts(index)?.configuration ?? tableFacts(table)?.heap_configuration ?? null;
  if (native?.parent_kind !== "table" || report.snapshot.server?.engine !== "mssql") return null;
  const expectedDataset = index ? "indexes" : "tables";
  if (report.snapshot.sources?.find((source) => source.source === expectedDataset)?.state === "unavailable") return null;
  const configuration = sectionBody(report, "native", "index_configuration") ?? [];
  const entries = configuration.filter((view) => view.context === null && view.dataset === expectedDataset && view.source_state !== "unavailable")
    .flatMap((view) => view.entries.map((entry) => ({ view, entry }))).filter(({ entry }) => entry.parent_kind === native.parent_kind && entry.parent_object.database_id === native.parent_object.database_id
      && entry.parent_object.object_id === native.parent_object.object_id
      && entry.parent_object.created_without_offset === native.parent_object.created_without_offset
      && entry.parent_modified_without_offset === native.parent_modified_without_offset
      && entry.index_id === native.index_id && entry.index_name === native.name
      && entry.parent_schema === native.parent_schema && entry.parent_name === native.parent_name);
  if (entries.length !== 1) return null;
  const { entry, view } = entries[0]!;
  const key = `${report.snapshot.id}:${entry.index_id}:${entry.parent_object.created_without_offset}`;
  const qualifications = [view.qualification, ...view.limitations, ...(view.source_reason ? [view.source_reason] : [])];
  if (index) return <tr className="ix-notes"><td colSpan={5}><IndexConfigurationDetails key={key} entry={entry} qualifications={qualifications} /></td></tr>;
  // A heap's own storage settings sit behind a tag beside the table's name.
  return <TagDetails key={key} label={t("ui.table_tags.heap_settings")} title={t("ui.index_configuration.title")}>
    <IndexConfigurationFields entry={entry} qualifications={qualifications} />
  </TagDetails>;
}
