import type { Engine } from "../../gen/Engine";
import type { SourceState } from "../../gen/SourceState";
import type { TableStat } from "../../gen/TableStat";
import { contextPreview } from "../../lib/context-preview";
import { digits } from "../../lib/format";
import { t } from "../../lib/i18n";
import { tableFacts } from "./facts";
import { MssqlTableCatalog } from "./MssqlTableCatalog";

const MAX_NATIVE_DESCRIPTION = 60;

/**
 * A memory-optimized table gets a header tag opening its native catalog fields, without a health or data-loss
 * interpretation. Ordinary disk-based tables (and an unknown setting) carry no tag.
 */
export function StorageConfiguration({ engine, table, sourceState }: {
  engine: Engine; table: TableStat; sourceState: SourceState | null;
}) {
  const configuration = tableFacts(table)?.storage_configuration;
  if (configuration?.memory_optimized !== true) return null;
  const unknown = t("ui.indexes.columnstore.native_null");
  const description = configuration.durability_desc === null
    ? null
    : contextPreview(configuration.durability_desc.replace(/\p{Cc}/gu, " "), MAX_NATIVE_DESCRIPTION).text;
  // Native tinyint 1 is SCHEMA_ONLY: the rows don't survive a restart.
  const label = configuration.durability === 1 ? t("ui.table_tags.memory_optimized_schema_only") : t("ui.table_tags.memory_optimized");
  return <MssqlTableCatalog engine={engine} sourceState={sourceState} label={label} title={t("view.table_storage.title")}>
    <dl>
      <dt>{t("view.table_storage.field.memory_optimized")}</dt>
      <dd>{t("ui.common.yes")}</dd>
      <dt>{t("view.table_storage.field.durability")}</dt>
      <dd>{configuration.durability === null ? unknown : digits(String(configuration.durability))}</dd>
      <dt>{t("view.table_storage.field.durability_desc")}</dt>
      <dd>{description === null ? unknown : <code>{description}</code>}</dd>
    </dl>
    <p className="muted">{t("view.table_storage.qualification")}</p>
  </MssqlTableCatalog>;
}
