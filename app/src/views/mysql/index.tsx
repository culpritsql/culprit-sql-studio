import { Galera } from "../../components/Galera";
import { GroupReplication } from "../../components/GroupReplication";
import { NativeValue } from "../../components/NativeObservationFields";
import type { ClusterHealth } from "../../gen/ClusterHealth";
import type { JobEntry } from "../../gen/JobEntry";
import type { JobExecutionTime } from "../../gen/JobExecutionTime";
import type { JobsSnapshot } from "../../gen/JobsSnapshot";
import type { OperationalFact } from "../../gen/OperationalFact";
import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import type { SourceOutcome } from "../../gen/SourceOutcome";
import { percent } from "../../lib/format";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import type { NativeEngineViews } from "../engine-registry";

export const MYSQL_EVENTS_SOURCE = SOURCE_IDS.MYSQL_SCHEDULED_EVENTS;

export function mysqlClusterHealth(snapshot: Pick<Snapshot, "observations">): ClusterHealth | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "mysql" && obs.body.data.fact.kind === "cluster-health") {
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
  const groupReplication = report.group_replication ?? [];
  const galera = report.galera ?? [];
  return <>
    {groupReplication.length > 0 && <GroupReplication key={`group-replication:${report.snapshot.id}`} reports={groupReplication} />}
    {galera.length > 0 && <Galera key={`galera:${report.snapshot.id}`} reports={galera} />}
  </>;
}

export const mysqlViews: NativeEngineViews = {
  hasOperationalHealth: (report: Report) => Boolean(mysqlClusterHealth(report.snapshot)),
  OperationalHealthCards: MysqlOperationalHealthCards,
  hasHealthEvidence: (report: Report) => (report.group_replication?.length ?? 0) > 0 || (report.galera?.length ?? 0) > 0,
  HealthPanels: MysqlHealthPanels,
  jobSources: [MYSQL_EVENTS_SOURCE],
  resolveJobsHeader: (evidence: JobsSnapshot | null, sources: SourceOutcome[]) => {
    if (evidence?.kind === "mysql-events" || (!evidence && sources.some((o) => o.source === MYSQL_EVENTS_SOURCE))) {
      return { source: MYSQL_EVENTS_SOURCE, scope: t("view.mysql_events.ui.scope"), title: t("view.mysql_events.title") };
    }
    return null;
  },
  matchJobEntry: (entry: JobEntry, fact: OperationalFact) =>
    entry.kind === "state" && fact.kind === "mysql-scheduled-event" && entry.job_id === null,
  renderJobExecutionTime: (time: JobExecutionTime) => {
    if (time.kind === "event-local") {
      return <>
        <NativeValue label={t("view.mysql_events.field.last_started")} value={time.started_without_offset} />
        <NativeValue label={t("view.mysql_events.field.time_zone")} value={time.event_time_zone ?? t("view.mysql_events.unknown")} />
      </>;
    }
    return null;
  },
};
