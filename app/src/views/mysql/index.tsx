import { sectionBody } from "../../lib/report-sections";
import { NativeValue } from "../../components/NativeObservationFields";
import type { ClusterHealth } from "../../gen/ClusterHealth";
import type { EngineFact } from "../../gen/EngineFact";
import type { JobEntry } from "../../gen/JobEntry";
import type { JobExecutionTime } from "../../gen/JobExecutionTime";
import type { MysqlErrorLogObservation } from "../../gen/MysqlErrorLogObservation";
import type { MysqlErrorLogSnapshot } from "../../gen/MysqlErrorLogSnapshot";
import type { MysqlFact } from "../../gen/MysqlFact";
import type { ObservationBody } from "../../gen/ObservationBody";
import type { Report } from "../../gen/Report";
import type { SessionMemorySnapshot } from "../../gen/SessionMemorySnapshot";
import type { Snapshot } from "../../gen/Snapshot";
import { percent } from "../../lib/format";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import type { JobsViewEvidence, NativeEngineViews, NativeFailureViewEvidence } from "../engine-registry";
import { ColumnStatistics } from "./ColumnStatistics";
import { Galera } from "./Galera";
import { GroupReplication } from "./GroupReplication";

type CapturedMysqlFact = Extract<EngineFact, { engine: "mysql" }>["fact"];
export type MysqlEvents = Extract<CapturedMysqlFact, { kind: "scheduled-events" }>["data"];

export const MYSQL_EVENTS_SOURCE = SOURCE_IDS.MYSQL_SCHEDULED_EVENTS;
const CLUSTER_HEALTH = "cluster-health" satisfies MysqlFact<unknown, unknown, unknown>["kind"];

export function mysqlClusterHealth(snapshot: Pick<Snapshot, "observations">): ClusterHealth | null {
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "mysql" && obs.body.data.fact.kind === CLUSTER_HEALTH) {
      return obs.body.data.fact.data;
    }
  }
  return null;
}

function mysqlEventsView(data: MysqlEvents): JobsViewEvidence {
  return {
    context: data.snapshot.context,
    read_complete: data.read_complete,
    sources: data.snapshot.sources,
    observations: data.snapshot.observations,
    fact: { engine: "mysql", fact: { kind: "scheduled-events", data } },
  };
}

function mysqlFailuresView(data: MysqlErrorLogSnapshot): NativeFailureViewEvidence {
  return {
    source: data.source,
    observed_from: data.observed_from,
    observed_until: data.observed_until,
    resource: data.resource,
    fact: { engine: "mysql", fact: { kind: "error-log", data } },
  };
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
  const groupReplication = sectionBody(report, "native", "group-replication") ?? [];
  const galera = sectionBody(report, "native", "galera") ?? [];
  return <>
    {groupReplication.length > 0 && <GroupReplication key={`group-replication:${report.snapshot.id}`} reports={groupReplication} />}
    {galera.length > 0 && <Galera key={`galera:${report.snapshot.id}`} reports={galera} />}
  </>;
}

function MysqlMetadata({ row }: { row: MysqlErrorLogObservation }) {
  return <>
    <dl>
      <div><dt>{t("ui.native_failures.priority")}</dt><dd><code>{row.priority}</code></dd></div>
      <div><dt>{t("ui.native_failures.error_code")}</dt><dd><code>{row.error_code ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.subsystem")}</dt><dd><code>{row.subsystem ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.thread")}</dt><dd><code>{row.thread_id ?? t("ui.common.unknown")}</code></dd></div>
    </dl>
    <p className="muted">{t("ui.native_failures.thread_note")}</p>
  </>;
}

export const mysqlViews: NativeEngineViews = {
  workloadReadNote: (capability) => {
    if (capability === "performance-schema") return t("ui.workload_unlock.reads_only.performance_schema");
    if (capability === "slow-log") return t("ui.workload_unlock.reads_only.slow_log");
    return undefined;
  },
  matchesPlanPaste: (text) => /"query_block"\s*:/.test(text) || /^(EXPLAIN: )?-> .+\(cost=/m.test(text),
  SchemaColumnStatistics: ColumnStatistics,
  hasOperationalHealth: (report: Report) => Boolean(mysqlClusterHealth(report.snapshot)),
  OperationalHealthCards: MysqlOperationalHealthCards,
  hasHealthEvidence: (report: Report) => (sectionBody(report, "native", "group-replication")?.length ?? 0) > 0 || (sectionBody(report, "native", "galera")?.length ?? 0) > 0,
  HealthPanels: MysqlHealthPanels,
  extractSessionMemory: (snapshot): SessionMemorySnapshot | null => {
    for (const obs of snapshot.observations ?? []) {
      if (obs.body.kind === "engine" && obs.body.data.engine === "mysql" && obs.body.data.fact.kind === "session-memory-snapshot") {
        return obs.body.data.fact.data;
      }
    }
    return null;
  },
  extractJobs: (snapshot) => {
    for (const obs of snapshot.observations ?? []) {
      if (obs.body.kind === "engine" && obs.body.data.engine === "mysql" && obs.body.data.fact.kind === "scheduled-events") {
        return mysqlEventsView(obs.body.data.fact.data);
      }
    }
    return null;
  },
  fromJobsFact: (fact: EngineFact) =>
    fact.engine === "mysql" && fact.fact.kind === "scheduled-events" ? mysqlEventsView(fact.fact.data) : null,
  resolveJobsHeader: (evidence: JobsViewEvidence) => {
    if (
      (evidence.fact.engine === "mysql" && evidence.fact.fact.kind === "scheduled-events")
    ) {
      return { source: MYSQL_EVENTS_SOURCE, scope: t("view.mysql_events.ui.scope"), title: t("view.mysql_events.title") };
    }
    return null;
  },
  matchJobEntry: (entry: JobEntry, body: ObservationBody) =>
    entry.kind === "state"
    && body.kind === "engine"
    && body.data.engine === "mysql"
    && body.data.fact.kind === "mysql-scheduled-event"
    && entry.row.job_id === null,
  renderJobExecutionTime: (time: JobExecutionTime) => {
    if (time.kind === "event-local") {
      return <>
        <NativeValue label={t("view.mysql_events.field.last_started")} value={time.started_without_offset} />
        <NativeValue label={t("view.mysql_events.field.time_zone")} value={time.event_time_zone ?? t("view.mysql_events.unknown")} />
      </>;
    }
    return null;
  },
  extractNativeFailures: (snapshot) => {
    for (const obs of snapshot.observations ?? []) {
      if (obs.body.kind === "engine" && obs.body.data.engine === "mysql" && obs.body.data.fact.kind === "error-log") {
        return mysqlFailuresView(obs.body.data.fact.data);
      }
    }
    return null;
  },
  fromNativeFailureFact: (fact: EngineFact) =>
    fact.engine === "mysql" && fact.fact.kind === "error-log" ? mysqlFailuresView(fact.fact.data) : null,
  matchNativeFailureRow: (fact: EngineFact, position: number) => {
    if (fact.engine !== "mysql" || fact.fact.kind !== "error-log") return null;
    const row = fact.fact.data.observations.find((item) => item.position === position);
    if (!row) return null;
    return {
      eventTime: <p className="muted">{t("ui.native_failures.event_time")} <code>{row.logged_at}</code></p>,
      metadata: <MysqlMetadata row={row} />,
    };
  },
};
