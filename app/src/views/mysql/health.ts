import { sectionBody } from "../../lib/report-sections";
import type { ClusterHealth } from "../../gen/ClusterHealth";
import type { MysqlFact } from "../../gen/MysqlFact";
import type { Report } from "../../gen/Report";
import type { SessionMemorySnapshot } from "../../gen/SessionMemorySnapshot";
import type { Snapshot } from "../../gen/Snapshot";
import type { HealthReader } from "../health-evidence";

const CLUSTER_HEALTH = "cluster-health" satisfies MysqlFact<unknown, unknown, unknown>["kind"];

export function mysqlClusterHealth(snapshot: Pick<Snapshot, "observations">): ClusterHealth | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "mysql" && obs.body.data.fact.kind === CLUSTER_HEALTH) {
      return obs.body.data.fact.data;
    }
  }
  return null;
}

export const health = Object.freeze<HealthReader>({
  hasOperationalHealth: (report: Report) => Boolean(mysqlClusterHealth(report.snapshot)),
  hasHealthEvidence: (report: Report) => (sectionBody(report, "native", "group_replication")?.length ?? 0) > 0 || (sectionBody(report, "native", "galera")?.length ?? 0) > 0,
  extractSessionMemory: (snapshot): SessionMemorySnapshot | null => {
    for (const obs of snapshot.observations ?? []) {
      if (obs.body.kind === "engine" && obs.body.data.engine === "mysql" && obs.body.data.fact.kind === "session-memory-snapshot") {
        return obs.body.data.fact.data;
      }
    }
    return null;
  },
});
