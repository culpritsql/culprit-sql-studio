import { sectionBody } from "../../lib/report-sections";
import type { ClusterHealth } from "../../gen/ClusterHealth";
import type { MysqlFact } from "../../gen/MysqlFact";
import type { Report } from "../../gen/Report";
import type { SessionMemorySnapshot } from "../../gen/SessionMemorySnapshot";
import type { Snapshot } from "../../gen/Snapshot";
import { percent } from "../../lib/format";
import { t } from "../../lib/i18n";
import type { NativeEngineViews } from "../engine-registry";
import { ColumnStatistics } from "./ColumnStatistics";
import { Galera } from "./Galera";
import { GroupReplication } from "./GroupReplication";

const CLUSTER_HEALTH = "cluster-health" satisfies MysqlFact<unknown, unknown, unknown>["kind"];

export function mysqlClusterHealth(snapshot: Pick<Snapshot, "observations">): ClusterHealth | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "mysql" && obs.body.data.fact.kind === CLUSTER_HEALTH) {
      return obs.body.data.fact.data;
    }
  }
  return null;
}

function MysqlOperationalHealthCards({ report }: { report: Report }) {
  const cluster = mysqlClusterHealth(report.snapshot);
  if (!cluster) return null;
  return <div className="operational-card">
    <h4>{t("ui.operational_health.galera")}</h4>
    <dl>{([
      ["ready", t("ui.operational_health.galera_ready"), cluster.ready],
      ["connected", t("ui.operational_health.galera_connected"), cluster.connected],
      ["primary", t("ui.operational_health.galera_primary"), cluster.primary_component],
    ] as const).map(([key, name, value]) => <div key={key}><dt>{name}</dt><dd>{value === null ? t("ui.operational_health.not_measured") : value ? t("ui.common.yes") : t("ui.common.no")}</dd></div>)}</dl>
    {cluster.local_state && <p>{cluster.local_state}</p>}
    {cluster.flow_control_paused !== null && <p className="muted">{t("ui.operational_health.flow_control", { share: percent(cluster.flow_control_paused) })}</p>}
  </div>;
}

function MysqlHealthPanels({ report }: { report: Report }) {
  const groupReplication = sectionBody(report, "native", "group_replication") ?? [];
  const galera = sectionBody(report, "native", "galera") ?? [];
  return <>
    {groupReplication.length > 0 && <GroupReplication key={`group-replication:${report.snapshot.id}`} reports={groupReplication} />}
    {galera.length > 0 && <Galera key={`galera:${report.snapshot.id}`} reports={galera} />}
  </>;
}

export const mysqlViews: NativeEngineViews = {
  SchemaColumnStatistics: ColumnStatistics,
  hasOperationalHealth: (report: Report) => Boolean(mysqlClusterHealth(report.snapshot)),
  OperationalHealthCards: MysqlOperationalHealthCards,
  hasHealthEvidence: (report: Report) => (sectionBody(report, "native", "group_replication")?.length ?? 0) > 0 || (sectionBody(report, "native", "galera")?.length ?? 0) > 0,
  HealthPanels: MysqlHealthPanels,
  extractSessionMemory: (snapshot): SessionMemorySnapshot | null => {
    for (const obs of snapshot.observations ?? []) {
      if (obs.body.kind === "engine" && obs.body.data.engine === "mysql" && obs.body.data.fact.kind === "session-memory-snapshot") {
        return obs.body.data.fact.data;
      }
    }
    return null;
  },
};
