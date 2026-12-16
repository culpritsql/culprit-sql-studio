import type { ActivityCategory } from "../gen/ActivityCategory";
import type { ActivityReport } from "../gen/ActivityReport";
import { count, percent, when } from "../lib/format";
import { t } from "../lib/i18n";
import type { QueryLink } from "../lib/query-navigation";
import { queryLabel } from "../lib/query-label";
import { waitColor } from "../lib/waits";
import { Pager, usePage } from "./ui/Pager";
import { Id } from "./ui/Id";

export function ActivityHistoryView({ activity, selected, onSelect, queryLink }: {
  activity: ActivityReport; selected?: string | null; onSelect: (key: string) => void; queryLink: QueryLink;
}) {
  const current = activity.categories.find((c) => c.key === selected) ?? activity.categories[0];
  const p = activity.period;
  return <section aria-label={t("ui.activity_history.label")}>
    <div className="notice activity-notice">
      <b>{t("ui.activity_history.retained", { observations: count(p.observations), weight: count(p.weighted_observations) })}</b>
      <p title={`${p.first_sample ?? ""} — ${p.last_sample ?? ""}`}>{p.first_sample && p.last_sample ? t("ui.activity_history.observed", { from: when(p.first_sample).short, to: when(p.last_sample).short }) : t("ui.activity_history.no_samples")}
        {p.partial && ` ${t("ui.common.read_partial")}`}</p>
      <p className="muted" title={`${p.requested_start} — ${p.requested_end}`}>{t("ui.activity_history.requested", { from: when(p.requested_start).short, to: when(p.requested_end).short, source: p.source.text })}</p>
      {p.notes.map((note, i) => <p className="muted" key={i}>{note.text}</p>)}
    </div>
    {current && <div className="waits-grid">
      <div className="waits-list" role="listbox" aria-label={t("ui.activity_history.categories")}>
        {activity.categories.map((c) => <button type="button" key={c.key} role="option" aria-selected={c.key === current.key}
          className={`waits-row ${c.key === current.key ? "on" : ""}`} onClick={() => onSelect(c.key)}
          style={{ "--cat": waitColor(c.key) } as React.CSSProperties}>
          <i className="swatch" /><span className="waits-row-text"><span className="name">{c.label}</span></span>
          <span className="waits-row-num"><b>{percent(c.share)}</b><span>{t("ui.activity_history.weight", { weight: count(c.weighted_observations) })}</span></span>
        </button>)}
      </div>
      <ActivityDetail key={current.key} category={current} queryLink={queryLink} />
    </div>}
  </section>;
}

const EVENTS_PER_PAGE = 25;
function ActivityDetail({ category: c, queryLink }: { category: ActivityCategory; queryLink: QueryLink }) {
  const { shown: events, pager } = usePage(c.events, EVENTS_PER_PAGE);
  return <div className="waits-detail">
    <div className="detail-head"><h3>{c.label}</h3><span className="pill">{t("ui.activity_history.share_of_weight", { share: percent(c.share) })}</span></div>
    <p className="muted">{t("ui.activity_history.category_summary", { n: c.observations, observations: count(c.observations), weight: count(c.weighted_observations) })}</p>
    <table className="grid"><thead><tr><th>{t("ui.common.node")}</th><th>{t("ui.activity_history.component")}</th><th>{t("ui.activity_history.native_event")}</th><th className="r">{t("ui.activity_history.observations")}</th><th className="r">{t("ui.activity_history.weight_heading")}</th></tr></thead>
      <tbody>{events.map((e, i) => <tr key={i}><td>{e.node ? <Id value={e.node} /> : t("ui.common.unknown")}</td><td>{e.component}</td><td className="mono" style={{ whiteSpace: "normal", overflowWrap: "anywhere" }}>{e.wait_event}{e.query_id && <div><Id value={e.query_id} /></div>}</td><td className="r">{count(e.observations)}</td><td className="r">{count(e.weighted_observations)}</td></tr>)}</tbody>
    </table>
    <Pager {...pager} />
    <h4 className="section-title">{t("ui.activity_history.queries")}</h4>
    <div className="wq-list">{c.queries.map((q) => <button type="button" className="wq-row" key={q.id}
      {...(q.text ? queryLink(q.id) : { disabled: true, title: t("ui.activity_history.outside_workload") })}>
      <span className="wq-share">{percent(q.share_of_category)}</span>
      {/* Named by its statement; the id stays on hover, where it can be read without crowding the list. */}
      <span className="wq-text" title={t("ui.common.query_id", { id: q.id })}>{queryLabel(q) ?? t("ui.activity_history.not_retained")}</span>
    </button>)}</div>
    {!c.queries.length && <p className="muted">{t("ui.activity_history.no_statement")}</p>}
  </div>;
}
