import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import type { SqliteFileHealth } from "../../gen/SqliteFileHealth";
import { bytes } from "../../lib/format";
import { t } from "../../lib/i18n";
import { slot, withElements } from "../../lib/message-parts";
import type { NativeEngineViews } from "../engine-registry";

export function sqliteFileHealth(snapshot: Pick<Snapshot, "observations">): SqliteFileHealth | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "sqlite" && obs.body.data.fact.kind === "file-health") {
      return obs.body.data.fact.data;
    }
  }
  return null;
}

function SqliteOperationalHealthCards({ report }: { report: Report }) {
  const sqlite = sqliteFileHealth(report.snapshot);
  if (!sqlite) return null;
  return <div className="operational-card">
    <h4>{t("ui.operational_health.sqlite_wal")}</h4>
    <p>{withElements(t("ui.operational_health.sqlite_wal_size", { size: slot(0) }), [<b key="size">{bytes(sqlite.wal_bytes)}</b>])}</p>
    <p className="muted">{t("ui.operational_health.sqlite_wal_note")}</p>
  </div>;
}

export const sqliteViews: NativeEngineViews = {
  defaultSchema: "main",
  matchesPlanPaste: (text) => /^QUERY PLAN\s*\n[|`]--/.test(text),
  hasOperationalHealth: (report: Report) => Boolean(sqliteFileHealth(report.snapshot)),
  OperationalHealthCards: SqliteOperationalHealthCards,
};
