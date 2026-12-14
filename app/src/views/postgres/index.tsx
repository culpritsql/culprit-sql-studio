import type { Report } from "../../gen/Report";
import { count } from "../../lib/format";
import { t } from "../../lib/i18n";
import type { EnginePanels } from "../engine-panels";
import { CountedDeadlockDetails } from "./CountedDeadlockDetails";
import { HypertableChunks, schemaTableHeading } from "./Hypertable";
import { TableSignalFacts } from "./TableSignalFacts";
import { postgresMultixacts } from "./health";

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

export const panels = Object.freeze<EnginePanels>({
  CountedDeadlockDetails,
  schemaTableHeading,
  SchemaTableHeaderPanels: HypertableChunks,
  SchemaTableFacts: TableSignalFacts,
  OperationalHealthDetails: PostgresOperationalHealthDetails,
});
