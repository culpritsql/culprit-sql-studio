import { Sql } from "@culpritsql/plan-viewer";
import { t } from "../../lib/i18n";
import type { StatementGrantProps } from "../engine-registry";
import { originalStatementGrant } from "./statement-grant-reference";

/** Original cache-entry text is read-only evidence, never a fabricated workload query or an execution action. */
export function CachedGrantStatement({ snapshot, reference }: StatementGrantProps) {
  const original = originalStatementGrant(snapshot, reference);
  if (!original) return <section aria-label={t("ui.statement_grants.evidence")}>
    <h3>{t("ui.statement_grants.evidence")}</h3>
    <p className="muted">{t("ui.statement_grants.missing")}</p>
  </section>;
  const { read, row } = original;
  const observation = read.description.observation;
  const partition = read.description.partition;
  if (observation.kind !== "snapshot" || partition.kind !== "instance-local") return null;
  return <section aria-label={t("ui.statement_grants.evidence")}>
    <h3>{t("ui.statement_grants.evidence")}</h3>
    <p className="muted">{t("ui.statement_grants.read", { source: read.description.source, from: observation.data.snapshot.observed_from, until: observation.data.snapshot.observed_until })}</p>
    {partition.member && <p className="muted">{t("ui.statement_grants.member", { member: partition.member.native.id })}</p>}
    {(!partition.member || !partition.epoch) && <p className="muted">{t("view.statement_grants.limit.owner")}</p>}
    {row.statement.state === "available"
      ? <div className="codeblock"><Sql text={row.statement.text} pretty={false} /></div>
      : <p className="muted">{t("ui.statement_grants.unavailable", { reason: row.statement.reason })}</p>}
  </section>;
}
