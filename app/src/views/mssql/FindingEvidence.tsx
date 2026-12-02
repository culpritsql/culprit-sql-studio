import { IoHeader, IoRow } from "../../components/EvidenceLayout";
import type { Finding } from "../../gen/Finding";
import { count, duration, when } from "../../lib/format";
import { key, t } from "../../lib/i18n";
import type { FindingEvidenceProps } from "../engine-registry";

/** The metric the lock-escalations check counts new escalations under, when an earlier scan is there to compare with. */
const ESCALATIONS_SINCE = key("check.lock_escalations.metric.since_previous");

/** Native metadata-cache totals have no per-event timestamps. Only a backend-qualified comparison supplies a delta. */
function escalationsSince(previousScan: string | undefined, finding: Finding): string {
  const counted = t("ui.beyond_time.escalations.since_load");
  const since = finding.metrics.find((m) => m.key === ESCALATIONS_SINCE)?.value;
  if (since === undefined || !previousScan) return `${counted} ${t("ui.beyond_time.escalations.unqualified_comparison")}`;
  const at = when(previousScan).short;
  return since > 0
    ? `${counted} ${t("ui.beyond_time.escalations.since_previous", { count: count(since), at })}`
    : `${counted} ${t("ui.beyond_time.escalations.none_since_previous", { at })}`;
}

export function FindingEvidence({ report, finding }: FindingEvidenceProps) {
  const { snapshot } = report;
  switch (finding.check) {
    case "lock-escalations": {
      const indexes = snapshot.indexes.filter((i) => {
        const c = i.contention;
        return `${i.schema}.${i.table}` === finding.subject.name && c && c.lock_escalations > 0;
      });
      if (!indexes.length) return null;
      const table = indexes[0]!.table;
      return (
        <section>
          <h3>{t("ui.beyond_time.evidence")}</h3>
          <div className="io-table" role="table" aria-label={t("ui.beyond_time.escalations.label", { table })}>
            <IoRow className="io-th">
              <IoHeader>{t("ui.beyond_time.on", { object: table })}</IoHeader>
              <IoHeader>{t("ui.beyond_time.escalations.table_locks")}</IoHeader>
              <IoHeader>{t("ui.beyond_time.lock_waits")}</IoHeader>
            </IoRow>
            {indexes.map((i) => {
              const c = i.contention!;
              const waits = c.row_lock_waits + c.page_lock_waits;
              return (
                <IoRow key={i.name}>
                  <span className="io-name" role="cell">
                    {i.name}
                  </span>
                  <span className="io-cell" role="cell">
                    {c.lock_escalations > 0 ? <b>{count(c.lock_escalations)}</b> : t("ui.beyond_time.none")}
                  </span>
                  <span className="io-cell" role="cell">
                    {waits > 0 ? `${count(waits)}, ${duration(c.row_lock_wait_ms + c.page_lock_wait_ms)}` : t("ui.beyond_time.none")}
                  </span>
                </IoRow>
              );
            })}
          </div>
          <p className="beyond-foot">
            {t("ui.beyond_time.escalations.explain")}{" "}
            {escalationsSince(snapshot.escalations_before?.taken_at, finding)}
          </p>
        </section>
      );
    }
    case "hot-rows":
    case "last-page-insert": {
      const index = snapshot.indexes.find((i) => `${i.schema}.${i.table}.${i.name}` === finding.subject.name);
      const c = index?.contention;
      if (!index || !c) return null;
      const rows: [string, number, number][] = [
        [t("ui.beyond_time.waits.row_locks"), c.row_lock_waits, c.row_lock_wait_ms],
        [t("ui.beyond_time.waits.page_locks"), c.page_lock_waits, c.page_lock_wait_ms],
        [t("ui.beyond_time.waits.page_latches"), c.page_latch_waits, c.page_latch_wait_ms],
      ];
      return (
        <section>
          <h3>{t("ui.beyond_time.evidence")}</h3>
          <div className="io-table" role="table" aria-label={t("ui.beyond_time.waits.label", { index: index.name })}>
            <IoRow className="four io-th">
              <IoHeader>{t("ui.beyond_time.on", { object: index.name })}</IoHeader>
              <IoHeader>{t("ui.beyond_time.waits.waits")}</IoHeader>
              <IoHeader>{t("ui.beyond_time.waits.in_all")}</IoHeader>
              <IoHeader>{t("ui.beyond_time.waits.average")}</IoHeader>
            </IoRow>
            {rows.map(([label, n, ms]) => (
              <IoRow key={label} className={`four ${n > 0 ? "" : "quiet"}`}>
                <span className="io-name" role="cell">
                  {label}
                </span>
                <span className="io-cell" role="cell">
                  {n > 0 ? count(n) : t("ui.beyond_time.none")}
                </span>
                <span className="io-cell" role="cell">
                  {n > 0 ? duration(ms) : "—"}
                </span>
                <span className="io-cell" role="cell">
                  {n > 0 ? <b>{duration(ms / n)}</b> : "—"}
                </span>
              </IoRow>
            ))}
          </div>
          <p className="beyond-foot">
            {c.lock_escalations > 0 ? `${t("ui.beyond_time.waits.escalations", { n: c.lock_escalations, count: count(c.lock_escalations) })} ` : ""}
            {c.sequential_key ? `${index.columns[0] != null ? t("ui.beyond_time.waits.column_grows", { column: index.columns[0] }) : t("ui.beyond_time.waits.key_grows")} ` : ""}
            {t("ui.beyond_time.waits.since_loaded")}
          </p>
        </section>
      );
    }
    default:
      return null;
  }
}
