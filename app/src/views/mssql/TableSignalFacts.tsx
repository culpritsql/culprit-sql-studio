import { TableFact } from "../../components/EvidenceLayout";
import { count, duration } from "../../lib/format";
import { tableSignalWarning } from "../../lib/health";
import { t } from "../../lib/i18n";
import type { TableSignalProps } from "../../components/BeyondTime";
import { indexFacts } from "./facts";

export function TableSignalFacts({ report, table }: TableSignalProps) {
  const contended = report.snapshot.indexes.flatMap((index) => {
    const contention = indexFacts(index)?.contention;
    return index.schema === table.schema && index.table === table.name && contention ? [{ name: index.name, contention }] : [];
  });
  if (!contended.length) return null;
  const lockMs = contended.reduce((total, { contention: c }) => total + c.row_lock_wait_ms + c.page_lock_wait_ms, 0);
  const waits = contended.reduce((total, { contention: c }) => total + c.row_lock_waits + c.page_lock_waits, 0);
  const worst = [...contended].sort((a, b) => b.contention.row_lock_wait_ms - a.contention.row_lock_wait_ms)[0]!;
  const latch = contended.reduce((total, { contention: c }) => total + c.page_latch_wait_ms, 0);
  const sequential = contended.find(({ contention: c }) => c.sequential_key && c.page_latch_waits > 0);
  return <>
    {waits > 0 && (
      <TableFact
        label={t("ui.beyond_time.lock_waits")}
        value={duration(lockMs)}
        warn={tableSignalWarning(report, table, (f) => f.facts?.cause === "row-lock-contention" || f.facts?.refine_role === "lock-escalations")}
        detail={t("ui.beyond_time.locks.detail", { n: waits, waits: count(waits), index: worst.name })}
        title={t("ui.beyond_time.locks.hint")}
      />
    )}
    {latch >= 1_000 && (
      <TableFact
        label={t("ui.beyond_time.latch.label")}
        value={duration(latch)}
        warn={tableSignalWarning(report, table, (f) => f.facts?.cause === "index-page-latch-contention")}
        detail={sequential ? t("ui.beyond_time.latch.last_page", { index: sequential.name }) : t("ui.beyond_time.latch.hot_pages")}
      />
    )}
  </>;
}
