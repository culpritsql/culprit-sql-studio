import { IoHeader, IoRow } from "../../components/EvidenceLayout";
import type { Finding } from "../../gen/Finding";
import { findingTable } from "../../lib/findings";
import { count, duration, when } from "../../lib/format";
import { key, t } from "../../lib/i18n";
import type { FindingEvidenceProps } from "../../components/BeyondTime";
import { indexFacts } from "./facts";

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

function indexReferences(finding: Finding) {
  return finding.facts?.catalog_refs?.filter((ref) => ref.kind === "index") ?? [];
}

export function FindingEvidence({ report, finding }: FindingEvidenceProps) {
  const { snapshot } = report;
  if (finding.facts?.refine_role === "lock-escalations") {
    const owner = findingTable(finding);
    if (!owner) return null;
    const { schema, table } = owner;
    const members = new Set(indexReferences(finding).map((ref) => ref.index));
    const indexes = snapshot.indexes.flatMap((i) => {
      const contention = indexFacts(i)?.contention;
      return i.schema === schema && i.table === table && members.has(i.name) && contention && contention.lock_escalations > 0
        ? [{ name: i.name, contention }] : [];
    });
    if (!indexes.length) return null;
    return (
      <section>
        <h3>{t("ui.beyond_time.evidence")}</h3>
        <div className="io-table" role="table" aria-label={t("ui.beyond_time.escalations.label", { table })}>
          <IoRow className="io-th">
            <IoHeader>{t("ui.beyond_time.on", { object: table })}</IoHeader>
            <IoHeader>{t("ui.beyond_time.escalations.table_locks")}</IoHeader>
            <IoHeader>{t("ui.beyond_time.lock_waits")}</IoHeader>
          </IoRow>
          {indexes.map(({ name, contention: c }) => {
            const waits = c.row_lock_waits + c.page_lock_waits;
            return (
              <IoRow key={name}>
                <span className="io-name" role="cell">
                  {name}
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
          {escalationsSince(snapshot.native?.facts.escalations_before?.taken_at, finding)}
        </p>
      </section>
    );
  }
  switch (finding.facts?.cause) {
    case "row-lock-contention":
    case "index-page-latch-contention": {
      const owner = findingTable(finding);
      const refs = indexReferences(finding);
      if (!owner || refs.length !== 1) return null;
      const name = refs[0]!.index;
      const matches = snapshot.indexes.filter((i) => i.schema === owner.schema && i.table === owner.table && i.name === name);
      if (matches.length !== 1) return null;
      const index = matches[0];
      const c = indexFacts(index)?.contention;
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
