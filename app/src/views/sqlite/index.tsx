import type { Report } from "../../gen/Report";
import { bytes } from "../../lib/format";
import { t } from "../../lib/i18n";
import { slot, withElements } from "../../lib/message-parts";
import type { EnginePanels } from "../engine-panels";
import { sqliteFileHealth } from "./health";

function SqliteOperationalHealthCards({ report }: { report: Report }) {
  const sqlite = sqliteFileHealth(report.snapshot);
  if (!sqlite) return null;
  return <div className="operational-card">
    <h4>{t("ui.operational_health.sqlite_wal")}</h4>
    <p>{withElements(t("ui.operational_health.sqlite_wal_size", { size: slot(0) }), [<b key="size">{bytes(sqlite.wal_bytes)}</b>])}</p>
    <p className="muted">{t("ui.operational_health.sqlite_wal_note")}</p>
  </div>;
}

export const panels = Object.freeze<EnginePanels>({
  OperationalHealthCards: SqliteOperationalHealthCards,
});
