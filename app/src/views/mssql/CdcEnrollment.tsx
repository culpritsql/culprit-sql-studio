import type { Engine } from "../../gen/Engine";
import type { SourceState } from "../../gen/SourceState";
import type { TableStat } from "../../gen/TableStat";
import { t } from "../../lib/i18n";
import { tableFacts } from "./facts";
import { MssqlTableCatalog } from "./MssqlTableCatalog";

/** A table tracked by change data capture gets a header tag; untracked or unknown enrollment carries none. */
export function CdcEnrollment({ engine, table, sourceState }: { engine: Engine; table: TableStat; sourceState: SourceState | null }) {
  if (tableFacts(table)?.tracked_by_cdc !== true) return null;
  return <MssqlTableCatalog engine={engine} sourceState={sourceState} label={t("ui.table_tags.cdc")} title={t("view.table_cdc.title")}>
    <dl>
      <dt>{t("view.table_cdc.tracked")}</dt>
      <dd>{t("ui.common.yes")}</dd>
    </dl>
    <p className="muted">{t("view.table_cdc.qualification")}</p>
  </MssqlTableCatalog>;
}
