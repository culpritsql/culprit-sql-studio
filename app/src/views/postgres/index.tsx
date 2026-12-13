import type { FreezeAge } from "../../gen/FreezeAge";
import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import { count } from "../../lib/format";
import { t } from "../../lib/i18n";
import type { NativeEngineViews } from "../engine-registry";
import { CountedDeadlockDetails } from "./CountedDeadlockDetails";
import { TableSignalFacts } from "./TableSignalFacts";

export function postgresMultixacts(snapshot: Pick<Snapshot, "observations">): FreezeAge[] {
  const out: FreezeAge[] = [];
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "postgres" && obs.body.data.fact.kind === "multixact-freeze-age") {
      out.push(obs.body.data.fact.data);
    }
  }
  return out;
}

function PostgresOperationalHealthDetails({ report }: { report: Report }) {
  const raw = postgresMultixacts(report.snapshot);
  if (raw.length === 0) return null;
  const multixacts = [...raw].sort((a, b) => b.age - a.age).slice(0, 100);
  return <details>
    <summary>{t("ui.operational_health.multixacts", { count: String(raw.length) })}</summary>
    {raw.length > 100 && <p className="muted">{t("ui.operational_health.multixacts_first_100")}</p>}
    <div className="operational-grid">{multixacts.map((m) => <div className="operational-card" key={m.subject}>
      <h4>{m.subject}</h4>
      <p>{t("ui.operational_health.multixact_age", { age: count(m.age) })}</p>
      <p className="muted">{m.freeze_max_age !== null ? t("ui.operational_health.multixact_freeze", { max: count(m.freeze_max_age) }) : t("ui.operational_health.multixact_no_freeze")}</p>
    </div>)}</div>
  </details>;
}

export const postgresViews: NativeEngineViews = {
  CountedDeadlockDetails,
  SchemaTableFacts: TableSignalFacts,
  hasOperationalHealth: (report: Report) => postgresMultixacts(report.snapshot).length > 0,
  OperationalHealthDetails: PostgresOperationalHealthDetails,
};
