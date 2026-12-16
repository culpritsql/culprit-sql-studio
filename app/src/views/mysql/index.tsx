import { sectionBody } from "../../lib/report-sections";
import type { Report } from "../../gen/Report";
import { percent } from "../../lib/format";
import { t } from "../../lib/i18n";
import type { EnginePanels } from "../engine-panels";
import { GroupPanels, type HealthLayout, type HealthPanelsProps } from "../../components/health-groups";
import { ColumnStatistics } from "./ColumnStatistics";
import { Galera } from "./Galera";
import { GroupReplication } from "./GroupReplication";
import { mysqlClusterHealth } from "./health";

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

type ClusterRow = { report: Report };

function GroupReplicationRow({ report }: ClusterRow) {
  const reports = sectionBody(report, "native", "group_replication") ?? [];
  return reports.length > 0 && <GroupReplication key={`group-replication:${report.snapshot.id}`} reports={reports} />;
}

function GaleraRow({ report }: ClusterRow) {
  const reports = sectionBody(report, "native", "galera") ?? [];
  return reports.length > 0 && <Galera key={`galera:${report.snapshot.id}`} reports={reports} />;
}

const MYSQL_HEALTH: HealthLayout<ClusterRow> = {
  replication: { "group-replication": GroupReplicationRow, galera: GaleraRow },
};

function MysqlHealthPanels({ report, group }: HealthPanelsProps) {
  return <GroupPanels layout={MYSQL_HEALTH} group={group} props={{ report }} />;
}

export const panels = Object.freeze<EnginePanels>({
  SchemaColumnStatistics: ColumnStatistics,
  OperationalHealthCards: MysqlOperationalHealthCards,
  HealthPanels: MysqlHealthPanels,
});
