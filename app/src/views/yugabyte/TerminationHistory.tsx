import { AboutData } from "../../components/AboutData";
import { EvidencePanel } from "../../components/EvidencePanel";
import { Id } from "../../components/ui/Id";
import { Pager, usePage } from "../../components/ui/Pager";
import { TimedText, When } from "../../components/ui/When";
import type { QueryTermination } from "../../gen/QueryTermination";
import type { TerminationHistory } from "../../gen/TerminationHistory";
import type { TerminationReason } from "../../gen/TerminationReason";
import { queryLookup, type QueryStat } from "../../lib/report-workload";
import { moment } from "../../lib/format";
import { key, t } from "../../lib/i18n";
import { queryLabel } from "../../lib/query-label";
import { openQuery } from "../../lib/navigation";
import { compareInstants, recordedInstant, type RecordedInstant } from "../../lib/recorded-instant";

const REASONS: Record<TerminationReason, () => string> = {
  "temp-file-limit": () => t("ui.termination_history.reason.temp_file_limit"),
  sigkill: () => t("ui.termination_history.reason.sigkill"),
  sigsegv: () => t("ui.termination_history.reason.sigsegv"),
  other: () => t("ui.termination_history.reason.other"),
};

function latestTerminationSummary(events: readonly QueryTermination[]): string | undefined {
  if (!events.length) return t("ui.termination_history.none");
  let latest: { event: QueryTermination; at: RecordedInstant } | undefined;
  for (const event of events) {
    const at = recordedInstant(event.ended_at);
    if (at && (!latest || compareInstants(at, latest.at) > 0)) latest = { event, at };
  }
  if (!latest) return undefined;
  return t("ui.termination_history.latest", { at: moment(latest.event.ended_at), reason: REASONS[latest.event.reason]() });
}

/** Dated unexpected backend terminations: one folded row, a paged table inside, the source and caveats under About. */
export function TerminationHistoryView({ history, queries }: { history: TerminationHistory; queries: readonly QueryStat[] | undefined }) {
  const records = history.events.slice(0, 1000);
  const { first, shown: events, pager } = usePage(records);
  const byId = queryLookup(queries);
  return <EvidencePanel layout="folded" title={t("ui.termination_history.heading")} count={records.length}
    tag={history.partial ? <span className="tag medium">{t("ui.replication.partial_read")}</span> : undefined}
    lede={latestTerminationSummary(records)}>
    {!records.length ? <p className="evidence-summary">{t("ui.termination_history.none")}</p> : <>
      <div className="table-wrap"><table className="grid"><thead><tr><th>{t("ui.termination_history.column.terminated")}</th><th>{t("ui.termination_history.column.reason")}</th><th>{t("ui.common.node")}</th><th>{t("ui.termination_history.column.query")}</th></tr></thead>
        <tbody>{events.map((event, i) => {
          const query = event.query_id ? byId(event.query_id) : undefined;
          return <tr key={first + i}>
            <td><When at={event.ended_at} /></td><td>{REASONS[event.reason]()}</td>
            <td>{event.node ? <Id value={event.node} /> : t("ui.common.unknown")}</td>
            <td>{event.query_id
              ? query
                ? <button type="button" className="link" title={event.query_id} onClick={() => openQuery(event.query_id!)}>{queryLabel(query) ?? t("ui.termination_history.open_query")}</button>
                : <span title={t("ui.termination_history.query_outside")}><Id value={event.query_id} /></span>
              : t("ui.termination_history.unresolved")}</td>
          </tr>;
        })}</tbody></table></div>
      <Pager {...pager} />
    </>}
    <AboutData limitations={[
      ...history.notes.map((note) => note.text),
      ...(history.events.length > records.length ? [t("ui.termination_history.first_records", { shown: String(records.length), total: String(history.events.length) })] : []),
    ]}>
      <p>{history.source.text}</p>
      <p>{history.visibility.text}</p>
      <p><TimedText message={key("ui.termination_history.requested")} times={{ from: history.requested_start, to: history.requested_end }} /></p>
    </AboutData>
  </EvidencePanel>;
}
