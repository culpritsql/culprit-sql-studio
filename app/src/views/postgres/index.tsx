import type { EngineFact } from "../../gen/EngineFact";
import type { FreezeAge } from "../../gen/FreezeAge";
import type { JobEntry } from "../../gen/JobEntry";
import type { ObservationBody } from "../../gen/ObservationBody";
import type { PostgresLogFailureObservation } from "../../gen/PostgresLogFailureObservation";
import type { PostgresLogFailuresSnapshot } from "../../gen/PostgresLogFailuresSnapshot";
import type { Report } from "../../gen/Report";
import type { Snapshot } from "../../gen/Snapshot";
import type { SourceOutcome } from "../../gen/SourceOutcome";
import type { TimescaleJobsSnapshot } from "../../gen/TimescaleJobsSnapshot";
import { count } from "../../lib/format";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import type { JobsViewEvidence, NativeEngineViews, NativeFailureViewEvidence } from "../engine-registry";
import { CountedDeadlockDetails } from "./CountedDeadlockDetails";
import { TableSignalFacts } from "./TableSignalFacts";

export const TIMESCALE_JOB_SOURCES = [
  SOURCE_IDS.TIMESCALE_JOBS,
  SOURCE_IDS.TIMESCALE_JOB_RUNS,
  SOURCE_IDS.TIMESCALE_CONTINUOUS_AGGREGATES,
] as const;

export function postgresMultixacts(snapshot: Pick<Snapshot, "observations">): FreezeAge[] {
  const out: FreezeAge[] = [];
  for (const obs of snapshot.observations ?? []) {
    if (obs.body.kind === "engine" && obs.body.data.engine === "postgres" && obs.body.data.fact.kind === "multixact-freeze-age") {
      out.push(obs.body.data.fact.data);
    }
  }
  return out;
}

function timescaleJobsView(data: { snapshot: TimescaleJobsSnapshot; read_complete: boolean }): JobsViewEvidence {
  return {
    context: data.snapshot.context,
    read_complete: data.read_complete,
    sources: data.snapshot.sources,
    observations: data.snapshot.observations,
    fact: { engine: "postgres", fact: { kind: "timescale-jobs", data } },
  };
}

function postgresFailuresView(data: PostgresLogFailuresSnapshot): NativeFailureViewEvidence {
  return {
    source: data.source,
    observed_from: data.observed_from,
    observed_until: data.observed_until,
    resource: data.resource,
    fact: { engine: "postgres", fact: { kind: "log-failures", data } },
  };
}

function PostgresOperationalHealthDetails({ report }: { report: Report }) {
  const raw = postgresMultixacts(report.snapshot);
  if (raw.length === 0) return null;
  const multixacts = [...raw].sort((a, b) => b.age - a.age).slice(0, 100);
  return <details>
    <summary>{t("ui.operational_health.multixacts", { count: String(raw.length) })}</summary>
    {raw.length > 100 && <p className="muted">{t("ui.operational_health.multixacts_first_100")}</p>}
    <div className="operational-grid">{multixacts.map((m) => <div className="operational-card" key={m.subject}>
      <h4>{m.subject}</h4>
      <p>{t("ui.operational_health.multixact_age", { age: count(m.age) })}</p>
      <p className="muted">{m.freeze_max_age !== null ? t("ui.operational_health.multixact_freeze", { max: count(m.freeze_max_age) }) : t("ui.operational_health.multixact_no_freeze")}</p>
    </div>)}</div>
  </details>;
}

function PostgresMetadata({ row }: { row: PostgresLogFailureObservation }) {
  return <>
    <dl>
      <div><dt>{t("ui.native_failures.sql_state")}</dt><dd><code>{row.sql_state}</code></dd></div>
      <div><dt>{t("ui.native_failures.severity")}</dt><dd><code>{row.severity ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.database_context")}</dt><dd><code>{row.database ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.process_id")}</dt><dd><code>{row.process_id ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.session_id")}</dt><dd><code>{row.session_id ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.session_start")}</dt><dd><code>{row.session_start ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.session_line")}</dt><dd><code>{row.session_line_number ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.query_id")}</dt><dd><code>{row.query_id ?? t("ui.common.unknown")}</code></dd></div>
      <div><dt>{t("ui.native_failures.backend_type")}</dt><dd><code>{row.backend_type ?? t("ui.common.unknown")}</code></dd></div>
    </dl>
    <p className="muted">{t("ui.native_failures.postgres_context_note")}</p>
    {row.statement.state === "available" && <details>
      <summary>{t("ui.native_failures.reported_statement")}</summary>
      <pre className="mono" style={{ whiteSpace: "pre-wrap", overflowWrap: "anywhere", maxHeight: "18rem", overflow: "auto" }}>{row.statement.text}</pre>
    </details>}
  </>;
}

export const postgresViews: NativeEngineViews = {
  defaultSchema: "public",
  workloadReadNote: (capability) => {
    if (capability === "pg-stat-statements") return t("ui.workload_unlock.reads_only.pg_stat_statements");
    return undefined;
  },
  matchesPlanPaste: (text) => /"Plan"\s*:\s*\{/.test(text) || /\(cost=[\d.]+\.\.[\d.]+ rows=/.test(text),
  CountedDeadlockDetails,
  SchemaTableFacts: TableSignalFacts,
  hasOperationalHealth: (report: Report) => postgresMultixacts(report.snapshot).length > 0,
  OperationalHealthDetails: PostgresOperationalHealthDetails,
  jobSources: TIMESCALE_JOB_SOURCES,
  extractJobs: (snapshot) => {
    for (const obs of snapshot.observations ?? []) {
      if (obs.body.kind === "engine" && obs.body.data.engine === "postgres" && obs.body.data.fact.kind === "timescale-jobs") {
        return timescaleJobsView(obs.body.data.fact.data);
      }
    }
    return null;
  },
  fromJobsFact: (fact: EngineFact) =>
    fact.engine === "postgres" && fact.fact.kind === "timescale-jobs" ? timescaleJobsView(fact.fact.data) : null,
  resolveJobsHeader: (evidence: JobsViewEvidence | null, sources: SourceOutcome[]) => {
    if (evidence?.fact.engine === "postgres" && evidence.fact.fact.kind === "timescale-jobs") {
      const window = evidence.fact.fact.data.snapshot.metadata.run_window;
      return {
        source: TIMESCALE_JOB_SOURCES[0],
        scope: t("ui.jobs.scope"),
        title: t("view.jobs.title"),
        windowNote: t("ui.jobs.window", { from: window.from, until: window.until }),
      };
    }
    if (!evidence && sources.some((o) => TIMESCALE_JOB_SOURCES.some((s) => s === o.source))) {
      return { source: TIMESCALE_JOB_SOURCES[0], scope: t("ui.jobs.scope"), title: t("view.jobs.title") };
    }
    return null;
  },
  matchJobEntry: (entry: JobEntry, body: ObservationBody) => {
    if (body.kind !== "engine" || body.data.engine !== "postgres") return false;
    const fact = body.data.fact;
    const shapeMatches = (entry.kind === "state" && fact.kind === "timescale-job-state")
      || (entry.kind === "retained-run" && fact.kind === "timescale-job-run")
      || (entry.kind === "continuous-aggregate" && fact.kind === "timescale-continuous-aggregate");
    if (!shapeMatches) return false;
    return "job_id" in fact.data ? fact.data.job_id === entry.row.job_id : entry.row.job_id === null;
  },
  extractNativeFailures: (snapshot) => {
    for (const obs of snapshot.observations ?? []) {
      if (obs.body.kind === "engine" && obs.body.data.engine === "postgres" && obs.body.data.fact.kind === "log-failures") {
        return postgresFailuresView(obs.body.data.fact.data);
      }
    }
    return null;
  },
  fromNativeFailureFact: (fact: EngineFact) =>
    fact.engine === "postgres" && fact.fact.kind === "log-failures" ? postgresFailuresView(fact.fact.data) : null,
  matchNativeFailureRow: (fact: EngineFact, position: number) => {
    if (fact.engine !== "postgres" || fact.fact.kind !== "log-failures") return null;
    const row = fact.fact.data.observations.find((item) => item.position === position);
    if (!row) return null;
    return {
      eventTime: <p className="muted">{row.timestamp_utc ? t("ui.native_failures.event_time") : t("ui.native_failures.local_event_time")} <code>{row.timestamp_utc ?? row.timestamp}</code></p>,
      metadata: <PostgresMetadata row={row} />,
    };
  },
};
