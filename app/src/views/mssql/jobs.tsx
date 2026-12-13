import type { JobsViewEvidence } from "../../components/Jobs";
import { NativeValue } from "../../components/NativeObservationFields";
import type { EngineFact } from "../../gen/EngineFact";
import type { JobEntry } from "../../gen/JobEntry";
import type { JobExecutionTime } from "../../gen/JobExecutionTime";
import type { MssqlAgentJobsSnapshot } from "../../gen/MssqlAgentJobsSnapshot";
import type { ObservationBody } from "../../gen/ObservationBody";
import { SOURCE_IDS } from "../../lib/health-sources";
import { t } from "../../lib/i18n";
import type { JobsReader } from "../job-evidence";

const AGENT_JOB_SOURCES = [
  SOURCE_IDS.MSSQL_AGENT_JOBS,
  SOURCE_IDS.MSSQL_AGENT_STEPS,
  SOURCE_IDS.MSSQL_AGENT_HISTORY,
  SOURCE_IDS.MSSQL_AGENT_CONTEXT,
] as const;

function agentJobsView(data: { snapshot: MssqlAgentJobsSnapshot; read_complete: boolean }): JobsViewEvidence {
  return {
    context: data.snapshot.context,
    read_complete: data.read_complete,
    sources: data.snapshot.sources,
    observations: data.snapshot.observations,
    fact: { engine: "mssql", fact: { kind: "agent-jobs", data } },
  };
}

export const jobs = Object.freeze<JobsReader>({
  fromFact: (fact: EngineFact) =>
    fact.engine === "mssql" && fact.fact.kind === "agent-jobs" ? agentJobsView(fact.fact.data) : null,
  header: (evidence: JobsViewEvidence) => {
    if (
      (evidence.fact.engine === "mssql" && evidence.fact.fact.kind === "agent-jobs")
    ) {
      return { source: AGENT_JOB_SOURCES[0], scope: t("view.mssql_agent_jobs.ui.scope"), title: t("view.mssql_agent_jobs.title") };
    }
    return null;
  },
  matchesEntry: (entry: JobEntry, body: ObservationBody) => {
    if (body.kind !== "engine" || body.data.engine !== "mssql") return false;
    const fact = body.data.fact;
    const shapeMatches = (entry.kind === "state" && (fact.kind === "mssql-agent-job" || fact.kind === "mssql-agent-step"))
      || (entry.kind === "retained-run" && fact.kind === "mssql-agent-history" && fact.data.step_id === "0")
      || (entry.kind === "retained-step" && fact.kind === "mssql-agent-history" && fact.data.step_id !== "0")
      || (entry.kind === "agent-context" && fact.kind === "mssql-agent-context");
    if (!shapeMatches) return false;
    return "job_id" in fact.data ? fact.data.job_id === entry.row.job_id : entry.row.job_id === null;
  },
  executionTime: (time: JobExecutionTime) => {
    if (time.kind === "mssql-agent-active") {
      return <>
        {time.observed_from && <NativeValue label={t("ui.jobs.execution.observed_from")} value={time.observed_from} />}
        {time.observed_until && <NativeValue label={t("ui.jobs.execution.observed_until")} value={time.observed_until} />}
        <NativeValue label={t("view.mssql_agent_jobs.field.observed_at")} value={time.observed_at} />
        <NativeValue label={t("view.mssql_agent_jobs.field.started")} value={time.started_without_offset} />
        {time.last_executed_step_id && <NativeValue label={t("view.mssql_agent_jobs.field.last_step")} value={time.last_executed_step_id} />}
        {time.last_executed_step_without_offset && <NativeValue label={t("view.mssql_agent_jobs.field.last_step_time")} value={time.last_executed_step_without_offset} />}
      </>;
    }
    if (time.kind === "mssql-local") {
      return <>
        <NativeValue label={t("view.mssql_agent_jobs.field.run_date")} value={time.run_date} />
        <NativeValue label={t("view.mssql_agent_jobs.field.run_time")} value={time.run_time} />
        <NativeValue label={t("view.mssql_agent_jobs.field.duration")} value={time.run_duration} />
        <NativeValue label={t("ui.jobs.execution.local_role")} value={t("ui.jobs.execution.local_time_role", { role: time.history_written_time ? "written" : "start" })} />
      </>;
    }
    return null;
  },
});
