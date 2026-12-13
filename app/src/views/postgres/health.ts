import type { FreezeAge } from "../../gen/FreezeAge";
import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import type { HealthReader } from "../health-evidence";

export function postgresMultixacts(snapshot: Pick<Snapshot, "observations">): FreezeAge[] {
  const out: FreezeAge[] = [];
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "postgres" && obs.body.data.fact.kind === "multixact-freeze-age") {
      out.push(obs.body.data.fact.data);
    }
  }
  return out;
}

export const health = Object.freeze<HealthReader>({
  hasOperationalHealth: (report: Report) => postgresMultixacts(report.snapshot).length > 0,
});
