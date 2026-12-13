import { TableFact } from "../../components/EvidenceLayout";
import { bytes, count, percent } from "../../lib/format";
import { tableSignalWarning } from "../../lib/health";
import { t } from "../../lib/i18n";
import type { TableSignalProps } from "../../components/BeyondTime";

export function TableSignalFacts({ report, table }: TableSignalProps) {
  const storage = table.storage;
  if (!storage) return null;
  const updates = table.updates ?? 0;
  const bloat = storage.bloat_bytes;
  const size = table.data_bytes ?? table.total_bytes ?? 0;
  return <>
    {storage.hot_updates != null && updates >= 100 && (
      <TableFact
        label={t("ui.beyond_time.hot.label")}
        value={percent(storage.hot_updates / updates)}
        warn={tableSignalWarning(report, table, (f) => f.facts?.cause === "hot-updates")}
        detail={storage.new_page_updates != null
          ? t("ui.beyond_time.hot.fillfactor_moved", { fillfactor: String(storage.fillfactor ?? 100), moved: count(storage.new_page_updates) })
          : t("ui.beyond_time.hot.fillfactor", { fillfactor: String(storage.fillfactor ?? 100) })}
        title={t("ui.beyond_time.hot.hint")}
      />
    )}
    {bloat != null && bloat > 0 && (
      <TableFact
        label={t("ui.beyond_time.bloat.label")}
        value={`≈ ${bytes(bloat)}`}
        warn={tableSignalWarning(report, table, (f) => f.facts?.refine_role === "table-bloat")}
        detail={t("ui.beyond_time.bloat.share", { share: percent(size > 0 ? bloat / size : 0) })}
        title={t("ui.beyond_time.bloat.hint")}
      />
    )}
  </>;
}
