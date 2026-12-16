import { databaseDeadlockGraphCount } from "../../lib/deadlock-scope";
import { ChevronRight, Copy, FileText, RefreshCw } from "lucide-react";
import { Prose } from "@culpritsql/plan-viewer";
import { createContext, useContext, useMemo, type MouseEvent, type ReactNode } from "react";
import type { MeasurementScope } from "../../gen/MeasurementScope";
import type { Report } from "../../gen/Report";
import type { Tile } from "../../gen/Tile";
import type { TileItem } from "../../gen/TileItem";
import type { TileKey } from "../../gen/TileKey";
import type { TileMetric } from "../../gen/TileMetric";
import type { TileStatus } from "../../gen/TileStatus";
import { copyAndTell } from "../../lib/clipboard";
import { STATUS_LABEL } from "../../lib/dashboard";
import { OpenFixInEditor } from "../../components/OpenFixInEditor";
import { moment, percent, when } from "../../lib/format";
import { t } from "../../lib/i18n";
import { keys } from "../../lib/keys";
import { queryLookup, type QueryStat } from "../../lib/report-workload";
import { querySummary } from "../../lib/query-summary";
import { currentReport, getState, scan, setState } from "../../lib/store";
import { openDeadlockGraphs } from "../Live";
import { initialQueryPlanId, rememberQueryTab } from "../Queries";
import { askForPlanRead } from "../../lib/query-plan-reads";
import { queryHistoryEmptyState } from "../../lib/query-history";

/** Open a query in Queries, on one of its tabs. */
export function openQuery(id: string, tab?: "summary" | "plan" | "history"): void {
  const report = currentReport(getState());
  const query = queryLookup(report?.snapshot.workload?.queries)(id);
  if (!report || !query) return;
  if (tab) rememberQueryTab(tab);
  setState({ view: "queries", query: id });
  // Changing the active view retires any previous one-use plan request.
  if (tab === "plan") askForPlanRead([report.snapshot.connection, report.snapshot.id, id, initialQueryPlanId(query), "plan"]);
}

export function openFinding(id: string): void {
  setState({ view: "overview", finding: id, changes: null });
}

/** The tile whose sentence is the page's headline: it isn't said twice (`Dashboard` provides it). */
export const HeadlineTile = createContext<TileKey | null>(null);

/** The headline is the sentence of the most urgent tile, which needs a look. A tile showing a sentence of its own in
 * the meantime (reading sessions, a failed refresh) is never that tile's headline: it's no longer bad or watch. Screen
 * readers still hear the sentence with the tile; the eye reads it once. */
function useRepeatsHeadline(tile: Tile): boolean {
  const leading = useContext(HeadlineTile);
  return leading === tile.key && (tile.status === "bad" || tile.status === "watch");
}

type FrameProps = {
  tile: Tile;
  /** What clicking the tile (or Enter on it) opens, in a few words. */
  action?: string;
  onOpen?: () => void;
  className?: string;
  /** The tile's numbers, read before its sentence. */
  hero?: ReactNode;
  children?: ReactNode;
  /** Shown instead of the detail line. */
  foot?: ReactNode;
  /** The hero already says what the takeaway says; the sentence stays for screen readers only. */
  heroSaysIt?: boolean;
};

/** Every tile: status and title, its numbers, the sentence, then the picture, then one quiet line. */
export function Frame({ tile, action, onOpen, className = "", hero, children, foot, heroSaysIt = false }: FrameProps) {
  const repeated = useRepeatsHeadline(tile) || (heroSaysIt && hero != null);
  const open = (e: MouseEvent) => {
    if (!onOpen) return;
    // Rows, chips and charts inside the tile do their own thing.
    if ((e.target as HTMLElement).closest("button, a, [data-own-click]")) return;
    onOpen();
  };
  const titleId = `dash-${tile.key}-title`;
  return (
    <section
      className={`dash-tile t-${tile.key} ${tile.status} ${onOpen ? "openable" : ""} ${className}`}
      data-tile={tile.key}
      // biome-ignore lint/a11y/noNoninteractiveTabindex: Enter or Space opens the tile's view; its own buttons stay separate stops
      tabIndex={0}
      aria-labelledby={titleId}
      aria-describedby={`dash-${tile.key}-takeaway`}
      onClick={open}
      onKeyDown={(e) => {
        if (onOpen && e.target === e.currentTarget && (e.key === "Enter" || e.key === " ")) {
          e.preventDefault();
          onOpen();
        }
      }}
    >
      <header className="dash-tile-head">
        <span className={`dash-dot ${tile.status}`} title={STATUS_LABEL[tile.status]} aria-label={STATUS_LABEL[tile.status]} role="img" />
        <h3 id={titleId}>{tile.title}</h3>
        <ScopeTag scope={tile.scope} />
        {onOpen && action && (
          <button type="button" className="dash-open" onClick={onOpen} tabIndex={-1} aria-hidden>
            {action} <ChevronRight size={12} />
          </button>
        )}
      </header>
      {hero}
      <p className={`dash-takeaway ${repeated ? "sr-only" : ""}`} id={`dash-${tile.key}-takeaway`}>
        <Prose text={tile.takeaway} />
      </p>
      {children}
      {foot !== undefined ? foot : tile.detail ? <Detail text={tile.detail} /> : null}
    </section>
  );
}

/** A tile's quiet last line: at most two lines, the whole of it on hover. */
export function Detail({ text }: { text: string }) {
  return (
    <p className="dash-detail" title={text.replaceAll("`", "")}>
      <Prose text={text} />
    </p>
  );
}

/** Missing default history can require a group choice rather than a database feature or permission change. */
export function QueryHistoryFrame({ tile, report }: { tile: Tile; report: Report }) {
  const state = queryHistoryEmptyState(report);
  return <Frame tile={state?.kind === "choose-group" ? { ...tile, takeaway: state.detail, detail: state.sourceReason } : tile} />;
}

export function metricText(tile: Tile, key: string): string | null {
  return tile.metrics.find((m) => m.key === key)?.text ?? null;
}

export function metricValue(tile: Tile, key: string): number {
  return tile.metrics.find((m) => m.key === key)?.value ?? 0;
}

export function Fix({ sql }: { sql: string }) {
  return (
    <div className="dash-fix" data-own-click>
      <code>{sql}</code>
      <button type="button" className="btn small" onClick={() => copyAndTell(sql, t("ui.common.copied"))} aria-label={t("ui.dashboard.copy_statement")}>
        <Copy size={12} /> {t("ui.common.copy")}
      </button>
    </div>
  );
}

export function severityOf(status: TileStatus | null): "high" | "medium" | "low" {
  return status === "bad" ? "high" : status === "watch" ? "medium" : "low";
}

export function queryLabel(item: TileItem, q: QueryStat | undefined): ReactNode {
  if (!q) return item.label;
  const s = querySummary(q.text, q.object_name, q.resolved_write_target);
  return (
    <>
      <span className="dash-verb">{s.verb}</span> {s.target ?? ""}
      {s.predicate && <span className="dash-pred"> · {s.predicate}</span>}
    </>
  );
}

/** How far counters reach: once in a tile's header when every row reaches as far, else on the rows that differ. */
function ScopeTag({ scope }: { scope?: MeasurementScope }) {
  const text = scope === "server" ? t("ui.dashboard.scope.server") : scope === "database" ? t("ui.dashboard.scope.database") : null;
  return text ? <span className="dash-scope">{text}</span> : null;
}

/** A tile row: what it is (up to two lines, never cut mid-word) and its value; both whole on hover. */
export function Row({ item, label, lead, onClick, disabled, title }: {
  item: TileItem;
  label?: ReactNode;
  lead?: ReactNode;
  onClick: () => void;
  disabled?: boolean;
  title?: string;
}) {
  return (
    <button type="button" className="dash-row" disabled={disabled} onClick={onClick} title={title ?? (item.value ? `${item.label} · ${item.value}` : item.label)}>
      {lead}
      <span className="dash-row-label clamp">{label ?? item.label}</span>
      <ScopeTag scope={item.scope} />
      {item.value && <span className="dash-row-value">{item.value}</span>}
    </button>
  );
}

export function HealthTile({ tile, onOpen }: { tile: Tile; onOpen: () => void }) {
  if (tile.status === "unavailable") return <Frame tile={tile} />;
  // The takeaway names the worst signal; the rows show the next ones, then the healthy ones with their values.
  const notable = tile.items.filter((i) => i.status === "bad" || i.status === "watch");
  const rows = [...notable.slice(1), ...tile.items.filter((i) => i.status !== "bad" && i.status !== "watch")].slice(0, 3);
  // A square per signal says how many are graded and how; with none graded, squares would only repeat the count.
  const graded = tile.items.some((i) => i.status === "good" || i.status === "watch" || i.status === "bad");
  return (
    <Frame
      tile={tile}
      action={t("ui.dashboard.action.all_signals")}
      onOpen={onOpen}
      hero={graded ? (
        <div className="dash-signals" role="img" aria-label={t("ui.dashboard.health.signals", { n: tile.items.length, count: String(tile.items.length) })}>
          {tile.items.map((i) => (
            <span key={i.id} className={`dash-signal ${i.status ?? "info"}`} title={`${i.label}: ${i.value ?? ""}`} />
          ))}
        </div>
      ) : undefined}
    >
      {rows.length > 0 && (
        <ul className="dash-rows compact">
          {rows.map((i) => (
            <li key={i.id}>
              <Row item={i} onClick={onOpen} lead={<i className={`sig-dot ${i.status}`} aria-hidden />} />
            </li>
          ))}
        </ul>
      )}
    </Frame>
  );
}

/** Up to two of a signal tile's numbers, smaller than the database-time tile's. */
function CompactStats({ metrics }: { metrics: TileMetric[] }) {
  return (
    <div className="dash-stats compact">
      {metrics.map((m) => (
        <div key={m.key} className="dash-stat">
          <b>{m.text}</b>
          <span>{m.label}</span>
        </div>
      ))}
    </div>
  );
}

/** The four signal tiles share one shape: the sentence (numbers first when it needs a look), then the rows behind it,
 * worst first. */
/** Rows are signals, or queries when `report` is given: those read like Top queries ("UPDATE orders · id = ?"), so two
 * statements on one table stay apart. */
export function SignalsTile({
  tile,
  action,
  onOpen,
  onRow,
  report,
}: {
  tile: Tile;
  action: string;
  onOpen: () => void;
  onRow?: (item: TileItem) => void;
  report?: Report;
}) {
  const byId = useMemo(() => queryLookup(report?.snapshot.workload?.queries), [report]);
  if (tile.status === "unavailable") return <Frame tile={tile} />;
  // In a calm tile the sentence states its numbers (an average, a rate, a count of runs). A tile that needs a look
  // leads with its finding's title instead, so its numbers come first.
  const needsLook = tile.status === "bad" || tile.status === "watch";
  return (
    <Frame tile={tile} action={action} onOpen={onOpen} hero={needsLook && tile.metrics.length > 0 && <CompactStats metrics={tile.metrics.slice(0, 2)} />}>
      {tile.items.length > 0 && (
        <ul className="dash-rows compact">
          {tile.items.map((i) => (
            <li key={i.id}>
              <Row
                item={i}
                label={queryLabel(i, byId(i.query_id))}
                onClick={() => (onRow ? onRow(i) : onOpen())}
                lead={<i className={`sig-dot ${i.status ?? "info"}`} aria-hidden />}
              />
            </li>
          ))}
        </ul>
      )}
    </Frame>
  );
}

export function DeadlocksTile({ tile, report }: { tile: Tile; report: Report }) {
  const d = report.snapshot.deadlocks;
  if (databaseDeadlockGraphCount(d) === null) {
    return <Frame tile={{ ...tile, status: "unavailable", takeaway: t("ui.dashboard.deadlocks.not_counted"), detail: d?.note ?? null, metrics: [], items: [], fix_sql: null }} action={t("ui.dashboard.action.deadlocks")} onOpen={openDeadlockGraphs} />;
  }
  if (tile.status === "unavailable" || !d) return <Frame tile={tile} />;
  if (d.counted != null && d.deadlocks.length === 0) {
    return (
      <Frame
        tile={tile}
        action={t("ui.dashboard.action.deadlocks")}
        onOpen={openDeadlockGraphs}
        foot={<Detail text={t("ui.dashboard.deadlocks.paste")} />}
        heroSaysIt={d.counted === 0}
        hero={
          <div className="dash-big">
            <b>{d.counted}</b>
            <span title={d.counted_since ? when(d.counted_since).full : undefined}>{d.counted_since ? t("ui.dashboard.deadlocks.counted_since", { time: when(d.counted_since).short }) : t("ui.dashboard.deadlocks.counted")}</span>
          </div>
        }
      />
    );
  }
  const end = Date.parse(report.snapshot.taken_at);
  const start = end - d.since_hours * 3_600_000;
  return (
    <Frame tile={tile} action={t("ui.dashboard.action.deadlocks")} onOpen={openDeadlockGraphs} hero={
      <div className="dash-ticks" role="img" aria-label={t("ui.dashboard.deadlocks.over", { n: d.deadlocks.length, count: String(d.deadlocks.length), h: d.since_hours, hours: String(d.since_hours) })}>
        {d.deadlocks.map((dl) => {
          const at = dl.at ? Date.parse(dl.at) : NaN;
          if (!Number.isFinite(at)) return null;
          const left = Math.min(100, Math.max(0, ((at - start) / (end - start)) * 100));
          return <span key={dl.id} style={{ left: `${left}%` }} title={dl.at ? `${dl.headline} · ${moment(dl.at)}` : dl.headline} />;
        })}
        <em>{t("ui.dashboard.hours_ago", { hours: String(d.since_hours >= 23.5 ? 24 : Math.round(d.since_hours)) })}</em>
        <em className="end">{t("ui.dashboard.now")}</em>
      </div>
    }>
      {tile.items.length > 0 && (
        <ul className="dash-rows compact">
          {tile.items.slice(0, 2).map((i) => (
            <li key={i.id}>
              <Row item={i} onClick={() => (i.finding_id ? openFinding(i.finding_id) : openDeadlockGraphs())} />
            </li>
          ))}
        </ul>
      )}
    </Frame>
  );
}

export function IndexesTile({ tile }: { tile: Tile }) {
  const open = () => setState({ view: "schema", advisor: true });
  const adds = metricValue(tile, "add");
  const cleanups = metricValue(tile, "cleanup");
  const candidate = tile.items.find((i) => i.kind === "index-add");
  return (
    <Frame tile={tile} action={t("ui.common.index_advisor")} onOpen={open} hero={(adds > 0 || cleanups > 0) && (
        <div className="dash-pair">
          <div className={`dash-big ${adds > 0 ? "" : "zero"}`}>
            <b>{adds}</b>
            <span>{t("ui.dashboard.indexes.to_add")}</span>
          </div>
          <div className={`dash-big ${cleanups > 0 ? "" : "zero"}`}>
            <b>{cleanups}</b>
            <span>
              {cleanups > 0 && metricValue(tile, "reclaim") > 0
                ? t("ui.dashboard.indexes.to_clean_up_reclaim", { reclaim: metricText(tile, "reclaim") ?? "" })
                : t("ui.dashboard.indexes.to_clean_up")}
            </span>
          </div>
        </div>
      )}>
      {candidate && (
        <ul className="dash-rows compact">
          <li>
            <button type="button" className="dash-row" onClick={() => (candidate.finding_id ? openFinding(candidate.finding_id) : open())}>
              <span className="dash-plus" aria-hidden>
                +
              </span>
              <span className="dash-row-label mono">{candidate.label}</span>
              <span className="dash-row-value">{candidate.value}</span>
            </button>
          </li>
        </ul>
      )}
    </Frame>
  );
}

export function PlansTile({ tile, report }: { tile: Tile; report: Report }) {
  const byId = useMemo(() => queryLookup(report.snapshot.workload?.queries), [report]);
  if (!report.snapshot.workload || tile.status === "unavailable") return <QueryHistoryFrame tile={tile} report={report} />;
  const top = tile.items[0]?.query_id;
  return (
    <Frame tile={tile} action={t("ui.common.view.plans")} onOpen={() => (top ? openQuery(top, "plan") : setState({ view: "queries" }))}>
      {tile.items.length > 0 && (
        <ul className="dash-rows compact">
          {tile.items.slice(0, 2).map((i) => (
            <li key={i.id}>
              <Row
                item={i}
                disabled={!byId(i.query_id)}
                onClick={() => i.query_id && openQuery(i.query_id, "plan")}
                title={t("ui.dashboard.plans.open", { share: percent(i.share) })}
                lead={<span className={`sev ${severityOf(i.status)}`} aria-hidden />}
              />
            </li>
          ))}
        </ul>
      )}
    </Frame>
  );
}

export function StatisticsTile({ tile, report }: { tile: Tile; report: Report }) {
  if (queryHistoryEmptyState(report)?.kind === "choose-group") return <QueryHistoryFrame tile={tile} report={report} />;
  // Statements from a log the application writes (SQLite): the step is a setting on the connection, not SQL.
  if (!report.snapshot.workload && report.snapshot.server.missing.some((m) => m.capability === "query-log")) {
    return (
      <Frame tile={tile} className="unlocking">
        <div className="dash-actions">
          <span className="muted">{t("ui.dashboard.statistics.log_only")}</span>
          <button type="button" className="btn small" onClick={() => setState({ view: "connections" })}>
            <FileText size={12} /> {t("ui.dashboard.statistics.add_log")}
          </button>
        </div>
      </Frame>
    );
  }
  if (!report.snapshot.workload) {
    const sql = tile.fix_sql;
    return (
      <Frame tile={tile} className="unlocking">
        {sql && (
          <div className="dash-fix" data-own-click>
            <code>{sql}</code>
            <button type="button" className="btn small" onClick={() => copyAndTell(sql, t("ui.common.copied"))} aria-label={t("ui.dashboard.copy_statement")}>
              <Copy size={12} /> {t("ui.common.copy")}
            </button>
            <OpenFixInEditor sql={sql} engine={report.snapshot.server.engine} className="btn small" title={t("ui.common.open_in_editor_title")} />
          </div>
        )}
        <div className="dash-actions">
          <span className="muted">{t("ui.dashboard.statistics.reads_only")}</span>
          <button type="button" className="btn small" onClick={() => scan(report.snapshot.connection)} title={t("ui.dashboard.statistics.rescan_title", { key: keys("⌘R") })}>
            <RefreshCw size={12} /> {t("ui.dashboard.statistics.rescan")}
          </button>
        </div>
      </Frame>
    );
  }
  const finding = tile.items.find((i) => i.finding_id);
  // The sentence says what the source covers (or the warning that replaces it); the detail line names locked checks.
  return (
    <Frame tile={tile} action={finding ? t("ui.dashboard.action.open_finding") : t("ui.common.view.queries")} onOpen={() => (finding?.finding_id ? openFinding(finding.finding_id) : setState({ view: "queries" }))}>
      {tile.fix_sql && tile.status !== "good" && <Fix sql={tile.fix_sql} />}
    </Frame>
  );
}
