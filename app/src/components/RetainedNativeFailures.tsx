import type { EngineFact } from "../gen/EngineFact";
import type { ImportedEventDeadlock } from "../gen/ImportedEventDeadlock";
import type { RetainedFailureReport } from "../gen/RetainedFailureReport";
import type { SourceOutcome } from "../gen/SourceOutcome";
import { SOURCE_IDS } from "../lib/health-sources";
import { t } from "../lib/i18n";
import { fromNativeFailureFact, matchNativeFailureRow, type NativeFailureViewEvidence } from "../views/engine-registry";
import { DeadlockGraph } from "./DeadlockGraph";
import { ObservationList, ObservationSourceIssue, observationReadIssue } from "./ObservationList";

export function RetainedNativeFailures({
  evidence: rawEvidence,
  report,
  importedDeadlocks = [],
}: {
  evidence: NativeFailureViewEvidence | EngineFact;
  report: RetainedFailureReport;
  importedDeadlocks?: ImportedEventDeadlock[];
}) {
  const evidence = "engine" in rawEvidence ? fromNativeFailureFact(rawEvidence) : rawEvidence;
  if (!evidence) return null;
  return <ObservationList collapseEntries source={evidence.source} time={t("ui.memory_failures.read_between", { from: evidence.observed_from, until: evidence.observed_until })} report={report} scope={t(evidence.resource?.kind === "instance" ? "ui.memory_failures.scope.server" : "ui.memory_failures.scope.unqualified")} renderEntry={(entry) => {
    const matched = matchNativeFailureRow(evidence.fact, entry.position);
    const deadlocks = importedDeadlocks.filter((graph) => graph.position === entry.position);
    return matched
      ? <article className="operational-card" key={entry.position}>
        <h4>{entry.title}</h4>
        <p>{entry.explanation}</p>
        {matched.eventTime}
        <details>
          <summary>{t("ui.memory_failures.investigation")}</summary>
          <p>{entry.investigation}</p>
          <p>{entry.verify}</p>
          {matched.metadata}
          <p className="muted">{t("ui.native_failures.message_omitted")}</p>
        </details>
        {deadlocks.map(({ graph }, index) => <details key={`${graph.id}:${index}`}><summary>{t("native_events.deadlock.graph")}</summary><DeadlockGraph deadlock={graph} /></details>)}
      </article>
      : <div className="operational-card" key={entry.position}><p>{t("ui.memory_failures.missing_row")}</p></div>;
  }}><p className="muted">{report.incident_input_explanation}</p></ObservationList>;
}

export function nativeFailureReadIssue(source: string | undefined, sources: SourceOutcome[], requested = false): SourceOutcome | undefined {
  return observationReadIssue(source ?? SOURCE_IDS.NATIVE_FAILURES, sources, requested);
}

export function NativeFailureSourceIssue({ source }: { source: SourceOutcome }) {
  return <ObservationSourceIssue source={source} title={t("view.native_failures.title")} />;
}
