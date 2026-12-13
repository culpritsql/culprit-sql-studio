import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import type { SqliteFileHealth } from "../../gen/SqliteFileHealth";
import type { HealthReader } from "../health-evidence";

export function sqliteFileHealth(snapshot: Pick<Snapshot, "observations">): SqliteFileHealth | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "sqlite" && obs.body.data.fact.kind === "file-health") {
      return obs.body.data.fact.data;
    }
  }
  return null;
}

export const health = Object.freeze<HealthReader>({
  hasOperationalHealth: (report: Report) => Boolean(sqliteFileHealth(report.snapshot)),
});
