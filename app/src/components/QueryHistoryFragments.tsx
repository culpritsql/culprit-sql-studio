import type { Report } from "../gen/Report";
import { digits } from "../lib/format";
import { t } from "../lib/i18n";
import { NativeReference, NativeValue, nativeTextPreview, queryHistoryReadTimes } from "./NativeObservationFields";
import { ObservationList } from "./ObservationList";

type RuntimeReport = NonNullable<Report["runtime_fragments"]>;
type WaitReport = NonNullable<Report["query_wait_fragments"]>;
type OriginalKey = RuntimeReport["entries"][number]["native"] | WaitReport["entries"][number]["native"];

function OriginalIdentities({ original }: { original: OriginalKey }) {
  return <details>
    <summary>{t("ui.page_server_reads.identities")}</summary>
    <dl>
      <NativeValue label={t("ui.page_server_reads.query")} value={original.references.query?.native.id} />
      <NativeValue label={t("ui.page_server_reads.plan")} value={original.references.plan?.native.id} />
    </dl>
    <NativeReference identity={original.native} />
  </details>;
}

export function RuntimeFragments({ report }: { report: RuntimeReport }) {
  return <ObservationList collapseEntries source={report.source} scope={t("view.runtime_fragments.limit.scope")}
    report={report} time={queryHistoryReadTimes(report)}
    renderEntry={(entry) => <article className="operational-card" key={JSON.stringify(entry.reference)} style={{ overflowWrap: "anywhere" }}>
      <h4>{t("view.runtime_fragments.entry", { executions: digits(entry.executions) })}</h4>
      <dl>
        <NativeValue label={t("view.runtime_fragments.first_end")} value={entry.first_execution_at} />
        <NativeValue label={t("view.runtime_fragments.last_end")} value={entry.last_execution_at} />
      </dl>
      {entry.metrics.map((metric, index) => <details key={index}><summary>{metric.title}</summary><dl>{metric.statistics.map((stat) => <NativeValue key={stat.key} label={stat.label} value={stat.text} />)}</dl></details>)}
      {entry.page_server_explanation && <details><summary>{entry.page_server_explanation.title}</summary><p>{entry.page_server_explanation.summary}</p><dl>{entry.page_server_explanation.metrics.map((metric) => <NativeValue key={metric.key} label={metric.label} value={metric.text} />)}</dl>{entry.page_server_explanation.limitations.map((limit) => <p className="muted" key={limit}>{limit}</p>)}</details>}
      <OriginalIdentities original={entry.native} />
    </article>} />;
}

export function QueryWaitFragments({ report }: { report: WaitReport }) {
  return <ObservationList collapseEntries source={report.source} scope={t("view.query_wait_fragments.limit.scope")}
    report={report} time={queryHistoryReadTimes(report)}
    renderEntry={(entry) => <article className="operational-card" style={{ overflowWrap: "anywhere" }} key={JSON.stringify(entry.reference)}>
      <h4>{nativeTextPreview(entry.category_description ?? entry.category, 256)}</h4>
      <p>{nativeTextPreview(entry.outcome_description ?? t("view.query_wait_fragments.unknown"), 256)}</p>
      <dl>{entry.metrics.map((metric) => <NativeValue key={metric.key} label={metric.label} value={metric.text} />)}</dl>
      <OriginalIdentities original={entry.native} />
    </article>} />;
}

export function QueryHistoryFragments({ report }: { report: Report }) {
  return <>
    {report.runtime_fragments && <RuntimeFragments key={report.snapshot.id} report={report.runtime_fragments} />}
    {report.query_wait_fragments && <QueryWaitFragments key={report.snapshot.id} report={report.query_wait_fragments} />}
  </>;
}
