import { TableFact } from "../../components/EvidenceLayout";
import type { IndexStat } from "../../gen/IndexStat";
import { count } from "../../lib/format";
import { t } from "../../lib/i18n";
import type { TableSignalProps } from "../../components/BeyondTime";

export function TableSignalFacts({ table }: TableSignalProps) {
  if (table.native?.engine !== "yugabyte") return null;
  const native = table.native.facts;
  return <>
    <TableFact
      label={t("ui.beyond_time.docdb.tablets")}
      value={native.tablets == null ? t("ui.beyond_time.unknown") : count(native.tablets)}
      detail={native.colocated ? t("ui.beyond_time.docdb.colocated") : t("ui.beyond_time.docdb.distributed")}
    />
    <TableFact
      label={t("ui.beyond_time.docdb.sharding")}
      value={native.hash_key_columns == null ? t("ui.beyond_time.unknown") : native.hash_key_columns > 0 ? t("ui.beyond_time.docdb.hash_columns", { n: native.hash_key_columns }) : t("ui.beyond_time.docdb.range")}
      detail={native.colocated ? t("ui.beyond_time.docdb.shared_size") : t("ui.beyond_time.docdb.no_heap")}
    />
  </>;
}

export function IndexKeyDetail({ index }: { index: IndexStat }) {
  if (index.native?.engine !== "yugabyte") return null;
  const native = index.native.facts;
  return <div className="muted">
    {native.hash_columns.length ? `HASH (${native.hash_columns.join(", ")})` : t("ui.indexes.range_sharded")}
    {native.tablets != null ? ` · ${t("ui.indexes.tablets", { n: native.tablets, count: String(native.tablets) })}` : ""}
  </div>;
}
