import type { JobEntry } from "../gen/JobEntry";
import type { JobExecutionProjection } from "../lib/report-events";
import type { JobsReport } from "../gen/JobsReport";
import type { MssqlAgentJobsMetadata } from "../gen/MssqlAgentJobsMetadata";
import type { Observation } from "../gen/Observation";
import type { TimescaleJobsMetadata } from "../gen/TimescaleJobsMetadata";
import type { JobsViewEvidence } from "../lib/scheduler";
import type { SchedulerSnapshot } from "../gen/SchedulerSnapshot";
import { fromNativeJobsFact } from "../views/job-evidence";
import type { MysqlEventsMetadata } from "../gen/MysqlEventsMetadata";
import { partial } from "./fixtures";

export const JOBS_SOURCE = "timescale-jobs";

export function jobPoint(index = 0): Observation {
  return partial<Observation>({
    source: JOBS_SOURCE,
    key: `job-state-${index}`,
    scope: "database",
    body: {
      kind: "engine",
      data: {
        engine: "postgres",
        fact: {
          kind: "timescale-job-state",
          data: {
            position: index + 1, observed_at: "2026-11-15T12:00:00.123456Z", job_id: String(1000 + index),
            procedure: { schema: "public", name: "native_procedure<script>job-canary</script>" },
            owner: "native_job_owner", scheduled: true, statistics: { reported_job_state: { kind: "running" }, total_runs: "9007199254740993" },
          },
        },
      },
    },
  });
}

function timescaleEvidence(rows: Observation[]): SchedulerSnapshot<TimescaleJobsMetadata, Observation> {
  return partial<SchedulerSnapshot<TimescaleJobsMetadata, Observation>>({
    context: {
      observed_from: "2026-11-15T12:00:00.123456Z", observed_until: "2026-11-15T12:00:01.123456Z",
      target: { scope: "database", identity: { engine: "postgres", database: "private-read-database-canary", location: { kind: "server", host: "private-read-host-canary", port: 5432, instance: null }, incarnation: null } },
      partition: { kind: "target" }, database_writable: true,
    },
    metadata: { run_window: { from: "2026-11-14T12:00:00.123456Z", until: "2026-11-15T12:00:00.123456Z" } },
    sources: [{ source: JOBS_SOURCE, state: "partial", records: rows.length, complete_scope: false, error_code: null, stopped: null }],
    observations: rows,
  });
}

export function jobsEvidence(rows = [jobPoint()]): JobsViewEvidence {
  return fromNativeJobsFact({ engine: "postgres", fact: { kind: "timescale-jobs", data: { read_complete: true, snapshot: timescaleEvidence(rows) } } })!;
}

export function jobsReport(rows = [jobPoint()]): JobsReport {
  const evidence = jobsEvidence(rows);
  return {
    context: evidence.context,
    sources: [{ source: JOBS_SOURCE, state: "partial", reason: { text: "Job-owner visibility remains partial." } }],
    read_complete: true, native_rows: rows.length, observed_rows: rows.length, entries_limited: false,
    title: "Recorded TimescaleDB jobs", summary: "Native job state and run outcomes remain independent.",
    limitations: ["Reported Running does not prove a worker or request.", "Job history retention and logging remain incomplete."],
    executions: noExecutions(evidence),
    entries: rows.map((row): JobEntry => {
      if (row.body.kind !== "engine" || row.body.data.engine !== "postgres" || row.body.data.fact.kind !== "timescale-job-state") {
        throw new Error("Job state fixture required");
      }
      const data = row.body.data.fact.data;
      return {
        kind: "state",
        row: {
          source: row.source, observation_key: row.key ?? "", job_id: data.job_id, state: null, occurred_at: null,
          entry: {
            title: { text: `Native job ${data.job_id}` }, explanation: { text: "The native view reports Running without an exact worker binding." },
            values: [], investigation: [{ text: "Inspect the original job point." }],
            verification: [{ text: "Read the supported native view without executing the job." }],
          },
          metrics: [
          { label: "Native lifetime run counter", key: "view.jobs.metric.total_runs", value: 0, unit: "text", text: "9007199254740993" },
          { label: "Current reported procedure", key: "view.jobs.metric.procedure", value: 0, unit: "text", text: data.procedure.name },
        ],
        },
      };
    }),
  };
}

export function agentJobEvidence(): JobsViewEvidence {
  const member = { engine: "mssql" as const, kind: "instance" as const, namespace: { id: "private-agent-machine", qualifiers: {} }, native: { id: "private-agent-instance", qualifiers: {} } };
  const snapshot = partial<SchedulerSnapshot<MssqlAgentJobsMetadata, Observation>>({
    context: { ...timescaleEvidence([]).context, target: { scope: "shared", identity: member }, partition: { kind: "instance-local", member, epoch: "original-agent-process" }, database_writable: null },
    observations: [{
      source: "mssql-agent-job-history",
      key: "original-agent-history",
      scope: "server",
      body: {
        kind: "engine",
        data: {
          engine: "mssql",
          fact: {
            kind: "mssql-agent-history",
            data: {
              observed_at: "2026-11-15T12:00:01.123456Z", job_id: "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb", step_id: "1", run_status: 0,
              instance_id: "2147483647", run_date: "20261115", run_time: "123456", run_duration: "250101", sql_message_id: "0",
              sql_severity: "0", retries_attempted: "0", reported_server: null, stored_step_name: "stored <script>agent-canary</script>",
            },
          },
        },
      },
    }],
    sources: [{ source: "mssql-agent-job-history", state: "partial", records: 1, complete_scope: false, error_code: null, stopped: null }],
  });
  return fromNativeJobsFact({ engine: "mssql", fact: { kind: "agent-jobs", data: { read_complete: true, snapshot } } })!;
}

export function agentJobsReport(evidence = agentJobEvidence()): JobsReport {
  return {
    context: evidence.context,
    sources: [{ source: "mssql-agent-job-history", state: "partial", reason: { text: "Retained history is partial." } }],
    read_complete: true, native_rows: 1, observed_rows: 1, entries_limited: false, executions: agentExecutions(evidence),
    title: "Recorded SQL Server Agent jobs", summary: "Retained failure is independent from the current definition.",
    limitations: ["Job local times have no recorded offset.", "An old failure does not establish a current failing job."],
    entries: [{
      kind: "retained-step",
      row: {
        source: "mssql-agent-job-history", observation_key: "original-agent-history", job_id: "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb", state: "failed", occurred_at: null,
        entry: {
          title: { text: "Retained execution record" }, explanation: { text: "This retained history row records failure, not a current failure." }, values: [],
          investigation: [{ text: "Inspect current definition and retained outcomes separately." }], verification: [{ text: "Take another bounded native read without executing jobs." }],
        },
        metrics: [
        { key: "view.mssql_agent_jobs.field.history_id", label: "Native history row ID", value: 0, unit: "text", text: "2147483647" },
        { key: "view.mssql_agent_jobs.field.duration", label: "Native duration (HHmmss)", value: 0, unit: "text", text: "250101" },
        { key: "view.mssql_agent_jobs.field.stored_step", label: "Stored historical label", value: 0, unit: "text", text: "stored <script>agent-canary</script>" },
      ],
      },
    }],
  };
}

export function mysqlEventEvidence(): JobsViewEvidence {
  const context = jobsEvidence([]).context;
  context.target = { scope: "database", identity: { engine: "mysql", database: "shop", location: { kind: "server", host: "private-native-event-host", port: 3306, instance: null }, incarnation: null } };
  context.partition = { kind: "instance-local", member: { engine: "mysql", kind: "instance", namespace: { id: "mysql-server", qualifiers: {} }, native: { id: "original-member", qualifiers: {} } }, epoch: "original-process" };
  const row = partial<Observation>({
    source: "mysql-scheduled-events",
    key: "original-event",
    scope: "database",
    body: {
      kind: "engine",
      data: {
        engine: "mysql",
        fact: {
          kind: "mysql-scheduled-event",
          data: {
            observed_at: context.observed_from, schema: "shop", name: "nightly <script>event-canary</script>",
            status: "disabled", event_type: "recurring", time_zone: "SYSTEM", last_started_without_offset: null,
          },
        },
      },
    },
  });
  const snapshot: SchedulerSnapshot<MysqlEventsMetadata, Observation> = {
    context,
    metadata: { scheduler_setting: "off", scheduler_observed_at: context.observed_from, database_event_visibility: true, layout: "available", session_time_zone: "+00:00", database_writable: true },
    sources: [{ source: "mysql-scheduled-events", records: 1, state: "collected", complete_scope: true, error_code: null, stopped: null }],
    observations: [row],
  };
  return fromNativeJobsFact({ engine: "mysql", fact: { kind: "scheduled-events", data: { read_complete: true, snapshot } } })!;
}

export function mysqlEventsReport(evidence = mysqlEventEvidence()): JobsReport {
  const row = evidence.observations[0]!;
  if (row.body.kind !== "engine" || row.body.data.engine !== "mysql" || row.body.data.fact.kind !== "mysql-scheduled-event") {
    throw new Error("original event point required");
  }
  const data = row.body.data.fact.data;
  return {
    context: evidence.context, sources: [{ source: row.source, state: "collected", reason: null }],
    read_complete: true, native_rows: 1, observed_rows: 1, entries_limited: false, executions: noExecutions(evidence),
    title: "Scheduled events", summary: "Event Scheduler setting: OFF. This is configuration, not a runtime result.",
    limitations: ["Last start is not a success or failure outcome."],
    entries: [{
      kind: "state",
      row: {
        source: row.source, observation_key: row.key ?? "", job_id: null, state: null, occurred_at: null,
        entry: {
          title: { text: "Recorded event" }, explanation: { text: "The event is recorded as disabled." }, values: [],
          investigation: [{ text: "Review the original event schedule." }], verification: [{ text: "Verify a specific run independently." }],
        },
        metrics: [{ label: "Event", key: "view.mysql_events.field.name", value: 0, unit: "text", text: data.name }],
      },
    }],
  };
}

function noExecutions(evidence: JobsViewEvidence): JobExecutionProjection {
  return {
    assessment: {
      read_complete: evidence.read_complete,
      sources: evidence.sources.map((source) => ({
        source: source.source, state: source.state, complete_scope: source.complete_scope, native_rows: source.records,
        observed_rows: evidence.observations.filter((row) => row.source === source.source).length,
        stopped: source.stopped, error_code: source.error_code,
      })),
      run_records: 0, step_records: 0, error_records: 0, last_start_records: 0,
      active_window_records: 0, utc_placed_records: 0, unplaced_records: 0, omitted_entries: 0,
    },
    entries: [], events: [],
  };
}

function agentExecutions(evidence: JobsViewEvidence): JobExecutionProjection {
  const projection = noExecutions(evidence);
  const row = evidence.observations[0]!;
  if (row.body.kind !== "engine" || row.body.data.engine !== "mssql" || row.body.data.fact.kind !== "mssql-agent-history") {
    throw new Error("Agent history UI fixture");
  }
  const native = row.body.data.fact.data;
  projection.assessment.step_records = 1; projection.assessment.unplaced_records = 1;
  projection.entries = [{
    reference: {
      source: row.source, observation_key: row.key ?? "",
      acquisition: { target_id: "a".repeat(64), member_id: "b".repeat(64), process_generation: "c".repeat(64), namespace: "d".repeat(64), observed_from: evidence.context.observed_from, observed_until: evidence.context.observed_until },
      native: { kind: "mssql-agent-history", job_id: native.job_id, history_id: native.instance_id, step_id: native.step_id, run_date: native.run_date, run_time: native.run_time },
    },
    status: "failed", label: { text: native.stored_step_name ?? "", origin: "stored" },
    time: { kind: "mssql-local", run_date: native.run_date, run_time: native.run_time, run_duration: native.run_duration, started_without_offset: "2026-11-15T12:34:56", duration_seconds: "90061", history_written_time: false },
    diagnostics: { kind: "mssql", sql_message_id: native.sql_message_id, sql_severity: native.sql_severity, retries_attempted: native.retries_attempted, native_status: native.run_status },
    placement: "native-local",
  }];
  return projection;
}
