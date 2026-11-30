import type { EngineFact } from "../gen/EngineFact";
import type { JobExecution } from "../gen/JobExecution";
import type { JobsReport } from "../gen/JobsReport";
import { findingMetric } from "../lib/format";
import { t } from "../lib/i18n";
import { observationRowsBySource } from "../lib/observation-rows";
import {
  ALL_JOB_SOURCES,
  fromNativeJobsFact,
  type JobsViewEvidence,
  matchNativeJobEntry,
  renderNativeJobExecutionTime,
  resolveNativeJobsHeader,
} from "../views/engine-registry";
import { NativeValue } from "./NativeObservationFields";
import { ObservationList } from "./ObservationList";

export const JOBS_SOURCES = ALL_JOB_SOURCES;

function normalizeJobsEvidence(evidence: JobsViewEvidence | EngineFact): JobsViewEvidence | null {
  return "engine" in evidence ? fromNativeJobsFact(evidence) : evidence;
}

/** Rust words the native conditions; references locate only the exact original row, never a current worker. */
export function Jobs({ evidence: rawEvidence, report }: { evidence: JobsViewEvidence | EngineFact; report: JobsReport }) {
  const evidence = normalizeJobsEvidence(rawEvidence);
  if (!evidence) return null;
  const sources = observationRowsBySource(evidence.observations, (row) => row.key ?? "");
  const sameRead = sameJobRead(evidence, report);
  const header = resolveNativeJobsHeader(evidence, report.sources);
  return <ObservationList collapseEntries source={header.source} report={report}
    scope={header.scope} entriesLabel={t("ui.jobs.inspect")}
    time={<>{t("ui.memory_failures.read_between", { from: evidence.context.observed_from, until: evidence.context.observed_until })} {header.windowNote}</>}
    renderEntry={(entry) => {
      const row = sources.get(entry.source)?.get(entry.observation_key);
      const matched = Boolean(sameRead && row && matchNativeJobEntry(entry, row.body));
      const execution = sameRead ? report.executions.entries.find((value) => value.reference.source === entry.source && value.reference.observation_key === entry.observation_key && value.reference.acquisition.observed_from === evidence.context.observed_from && value.reference.acquisition.observed_until === evidence.context.observed_until) : undefined;
      return matched ? <article className="operational-card" key={`${entry.source}:${entry.observation_key}`}>
        <h4>{entry.title}</h4><p>{entry.explanation}</p>
        {execution && <ExecutionFields entry={execution} />}
        <dl>{entry.metrics.map((metric, index) => <NativeValue key={`${metric.key}:${index}`} label={metric.label} value={findingMetric(metric)} />)}</dl>
        <details><summary>{t("ui.memory_failures.investigation")}</summary><p>{entry.investigation}</p><p>{entry.verify}</p></details>
      </article> : <div className="operational-card" key={`${entry.source}:${entry.observation_key}`}><p>{t("ui.memory_failures.missing_row")}</p></div>;
    }} />;
}

/** Native local fields stay literal. Only the backend's qualified UTC record enters an actual timeline. */
function ExecutionFields({ entry }: { entry: JobExecution }) {
  const time = entry.time;
  return <details><summary>{t("ui.jobs.execution.inspect")}</summary>
    <p>{t("ui.jobs.execution.status", { status: entry.status === "in-progress" ? "progress" : entry.status })}</p>
    <p>{entry.placement === "source-qualified-window" ? t("ui.jobs.execution.window_placement") : t("ui.jobs.execution.placement", { placement: entry.placement === "native-local" ? "local" : entry.placement === "no-native-run-identity" ? "unidentified" : entry.placement === "ambiguous-native-identity" ? "ambiguous" : "utc" })}</p>
    <dl>{time.kind === "utc" ? <>
      <NativeValue label={t("view.jobs.metric.started_at")} value={time.started_at} />
      <NativeValue label={t("view.jobs.metric.finished_at")} value={time.reported_until ?? t("view.mysql_events.unknown")} />
    </> : renderNativeJobExecutionTime(time)}</dl>
  </details>;
}

/** Context retained beside a UTC comparison, without assigning native-local rows to either period. */
export function JobComparisonContext({ evidence: rawEvidence, report }: { evidence?: JobsViewEvidence | EngineFact | null; report?: JobsReport | null }) {
  if (!report) return null;
  const assessment = report.executions.assessment;
  const unplaced = assessment.unplaced_records > 0;
  const incomplete = !assessment.read_complete || assessment.omitted_entries > 0 || assessment.sources.some((source) => !source.complete_scope || (source.state !== "collected" && source.state !== "empty"));
  if (!unplaced && !incomplete) return null;
  const evidence = rawEvidence ? normalizeJobsEvidence(rawEvidence) : null;
  const matched = evidence != null && sameJobRead(evidence, report);
  return <details className="wc-group" aria-label={t("ui.what_changed.jobs_context.title")}>
    <summary>{t("ui.what_changed.jobs_context.title")}</summary>
    {unplaced && <p className="muted">{t("ui.what_changed.jobs_context.clock")}</p>}
    {incomplete && <p className="muted">{t("ui.what_changed.jobs_context.coverage")}</p>}
    {matched ? <>
      <p className="muted">{t("ui.what_changed.jobs_context.scope", { scope: report.context.target.scope })}</p>
      <Jobs evidence={evidence} report={report} />
    </> : <p>{t("ui.memory_failures.missing_row")}</p>}
  </details>;
}

function sameJobRead(evidence: JobsViewEvidence, report: JobsReport): boolean {
  return JSON.stringify(evidence.context) === JSON.stringify(report.context);
}
