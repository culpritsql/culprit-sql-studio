import { TableFact } from "../../components/EvidenceLayout";
import { t } from "../../lib/i18n";
import type { TableSignalProps } from "../../components/BeyondTime";

export function ColumnStatistics({ report, table }: TableSignalProps) {
  const { histograms } = report.snapshot;
  if (histograms == null) return null;
  const columns = histograms.filter((h) => h.table.toLowerCase() === table.name.toLowerCase());
  // MariaDB also records column statistics without a histogram. Those rows have no histogram kind.
  return <TableFact
    label={columns.some((h) => h.kind == null) ? t("ui.beyond_time.histograms.column_statistics") : t("ui.beyond_time.histograms.label")}
    value={columns.length ? t("ui.beyond_time.histograms.columns", { n: columns.length }) : t("ui.beyond_time.none")}
    detail={columns.length ? columns.map((h) => h.column).join(", ") : t("ui.beyond_time.histograms.none")}
  />;
}
