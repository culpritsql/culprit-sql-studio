import { ownReport } from "../../lib/report-sections";
import type { ClusterHealth } from "../../gen/ClusterHealth";
import type { MysqlFact } from "../../gen/MysqlFact";
import type { Report } from "../../gen/Report";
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
  hasHealthEvidence: (report: Report) => (ownReport(report, "mysql", "group_replication")?.length ?? 0) > 0 || (ownReport(report, "mysql", "galera")?.length ?? 0) > 0,
  sessionMemory: (report) => {
    for (const obs of report.snapshot.observations ?? []) {
      if (obs.body.kind === "engine" && obs.body.data.engine === "mysql" && obs.body.data.fact.kind === "session-memory-snapshot") {
        return { evidence: obs.body.data.fact.data, report: ownReport(report, "mysql", "session_memory") };
      }
    }
    return null;
  },
});
