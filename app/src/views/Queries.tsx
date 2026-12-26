import { ArrowDown, ArrowUpDown, ChevronDown, ChevronLeft, ChevronRight, Ellipsis, GitCompareArrows, Search, SquareArrowOutUpRight } from "lucide-react";
import { useDeferredValue, useEffect, useMemo, useRef, useState, type ReactNode } from "react";
import { LookToggle, PlanHead, usePlanViewer, type PlanLook, rememberedLook, rememberLook, Sql } from "@culpritsql/plan-viewer";
import { CutSqlNote } from "../components/CutSqlNote";
import { PlanSurface } from "../components/PlanSurface";
import { NativeErrorDetail } from "../components/NativeErrorDetail";
import { LastActualRun, PlanSourceToggle, type PlanSource } from "../components/ActualRun";
import { evidencePresentation, measuresRuns, statementMetrics } from "../lib/engines";
import { hasSparkline, QueryTrend, Sparkline } from "../components/Trends";
import { RuntimeSpread } from "../components/RuntimeSpread";
import { PlanForcingStatus } from "../components/PlanForcingStatus";
import { QueryCostsPanel } from "../components/QueryCostsPanel";
import { AboutFold } from "../components/ui/AboutFold";
import { Id } from "../components/ui/Id";
import { InfoTip } from "../components/ui/InfoTip";
import { Menu, MenuItem } from "../components/ui/Menu";
import { TimedText } from "../components/ui/When";
import { NativeQueryWork, nativeCompileHistory } from "./engine-panels";
import { RESOURCE_MEASURES, formatResource, hasStorageEntries, isResourceMeasure, readsPerRun, resourceLabel, resourceValue, runsFigure, runsNote, type ResourceMeasure } from "./query-measurements";
import { queryLookup, type PlanVariant, type QueryStat } from "../lib/report-workload";
import type { Finding } from "../gen/Finding";
import type { Plan } from "../gen/Plan";
import type { Report } from "../gen/Report";
import { api, operationError, type ApiError } from "../lib/api";
import { OpenQueryInEditor } from "../components/OpenQueryInEditor";
import { regressedQueryIds } from "../lib/findings";
import { slowerPlan } from "../lib/health";
import { count, duration, oneLine, percent } from "../lib/format";
import { useHotkeys } from "../lib/hotkeys";
import { key, t } from "../lib/i18n";
import { addPlan, compare } from "../lib/plans";
import { askForPlanRead, queryPlanReads, retirePlanRead, takePlanRead } from "../lib/query-plan-reads";
import { LatestRequest } from "../lib/requests";
import { queryLabel, queryLabelParts } from "../lib/query-label";
import { workloadSource, figures, honest, workloadKind, windowPhrase, type Figures, type Honest } from "../lib/rates";
import { toast, useStore } from "../lib/store";
import { compareSince, openFinding, openQuery } from "../lib/navigation";
import { type DetailTab, initialQueryPlanId, rememberedTab, rememberQueryTab } from "../lib/query-tabs";
import { tabListKeys } from "../lib/keys";
import { largestKnownFirst } from "../lib/known-order";
import { slot, withElements } from "../lib/message-parts";
import { QueryHistoryEmpty } from "../components/QueryHistoryEmpty";
import "./queries.css";

const PAGE_SIZE = 100;
type QueryEntry = { position: number; query: QueryStat; figures: Figures; search: string };

type SortKey = "share" | "runs" | "avg" | "max" | "rows" | "reads" | ResourceMeasure;

type ColumnKey = "runs" | "avg" | "max" | "rows" | "reads";

const readLabels = {
  pages: key("ui.queries.metric.pages_read"),
  rows_examined: key("ui.queries.metric.rows_examined"),
  rows_read: key("ui.queries.metric.rows_read"),
};

/** A measure column's heading: one short word, its full name in the tooltip. */
const MEASURE_HEADING = {
  cpu: key("ui.queries.col.cpu"),
  bytes_read: key("ui.queries.col.bytes_read"),
  memory: key("ui.queries.col.memory"),
  p95: key("ui.queries.col.p95"),
};

/** `optional` columns step aside on narrow panes (container queries) before the table would scroll sideways. */
const COLUMNS: { key: ColumnKey; optional?: boolean }[] = [
  { key: "runs" },
  { key: "avg" },
  { key: "max", optional: true },
  { key: "rows", optional: true },
  { key: "reads", optional: true },
];

/** A header that sorts by its column, largest first: one button, its arrow showing which column orders the table. */
function SortHeader({ field, selected, onSort, label, title, optional, children }: {
  field: SortKey;
  selected: SortKey;
  onSort: (field: SortKey) => void;
  label: string;
  title?: string;
  optional?: boolean;
  /** Anything beside the button in the header (a measure chooser). */
  children?: ReactNode;
}) {
  const active = selected === field;
  return (
    <th scope="col" aria-sort={active ? "descending" : undefined}
      className={`queries-sortable ${field === "share" ? "" : "r"} ${active ? "sorted" : ""} ${optional ? "col-optional" : ""}`}>
      <span className="queries-sort">
        <button type="button" onClick={() => onSort(field)} title={title}>
          <span>{label}</span>
          {active ? <ArrowDown size={12} aria-hidden /> : <ArrowUpDown size={12} aria-hidden />}
        </button>
        {children}
      </span>
    </th>
  );
}

/** A column heading reflects the native measurements present in this workload. */
function columnLabel(key: ColumnKey, storageEntries: boolean, runsHeader: string): string {
  switch (key) {
    case "runs":
      return runsHeader;
    case "avg":
      return t("ui.queries.col.avg");
    case "max":
      return t("ui.queries.col.max");
    case "rows":
      return t("ui.queries.col.rows");
    case "reads":
      return storageEntries ? t("ui.queries.col.entries") : t("ui.queries.col.reads");
  }
}

function columnTitle(key: ColumnKey, storageEntries: boolean, rates: Honest): string | undefined {
  if (key === "reads" && storageEntries) return t("ui.queries.col.entries_title");
  if (key === "runs" && !rates.perDay) return t("ui.queries.col.runs_title", { suffix: rates.suffix });
  return undefined;
}

/**
 * One unit per column: the header says runs a day or runs in the window, and a row counted another way (a burst, the
 * latest interval only, a daily rate under a total) carries a mark whose tooltip says how it was counted.
 */
function RunsCell({ f, perDay }: { f: Figures; perDay: boolean }) {
  const note = runsNote(f, perDay);
  if (!note) return <span title={f.said ?? (f.over ? t("ui.common.over", { over: f.over }) : undefined)}>{runsFigure(f)}</span>;
  return (
    <span title={note}>
      {runsFigure(f)}
      <span className="queries-runs-flag" role="img" aria-label={note}>*</span>
    </span>
  );
}

/** Verb, table and key predicate on one line ("SELECT orders · customer_id = @P1"); the statement on hover. */
function QueryCell({ q }: { q: QueryStat }) {
  const s = queryLabelParts(q);
  const text = oneLine(q.text);
  if (!s) return <span className="qsum" title={text}>{text}</span>;
  const subject = s.target ?? s.rest;
  return (
    <span className="qsum" title={text}>
      <b>{s.verb}</b>
      {subject && <span className={s.target ? "qsum-table" : "qsum-rest"}>{subject}</span>}
      {s.predicate && <span className="qsum-pred">{s.predicate}</span>}
    </span>
  );
}

/** A column's value for sorting, null where nobody measured it: share, runs and average as the report states them
 * (`figures`: over Culprit's scans where they measured the statement). */
function value(entry: QueryEntry, key: SortKey): number | null {
  const q = entry.query;
  if (isResourceMeasure(key)) return resourceValue(q, key);
  switch (key) {
    case "share":
      return entry.figures.share;
    case "runs":
      return entry.figures.runs;
    case "avg":
      return entry.figures.mean;
    case "max":
      return q.max_time_ms;
    case "rows":
      return entry.figures.rowsPerRun;
    case "reads":
      return readsPerRun(q, entry.figures);
  }
}

/** The rows of the table by one column, largest first. */
export function sortedBy(entries: QueryEntry[], key: SortKey): QueryEntry[] {
  return [...entries].sort((a, b) => largestKnownFirst(value(a, key), value(b, key)));
}

/** The measure column's header: sorts by the shown measure; the chevron picks another. */
function MeasureHeader({ measure, measures, selected, onSort, onChoose }: {
  measure: ResourceMeasure;
  measures: ResourceMeasure[];
  selected: SortKey;
  onSort: (field: SortKey) => void;
  onChoose: (measure: ResourceMeasure) => void;
}) {
  return (
    <SortHeader field={measure} selected={selected} onSort={onSort} label={t(MEASURE_HEADING[measure])} title={resourceLabel(measure)}>
      {measures.length > 1 && (
        <Menu label={t("ui.queries.choose_measure")} title={t("ui.queries.choose_measure")} trigger={<ChevronDown size={12} />}
          triggerClassName="queries-measure-choose" className="queries-measure-menu" align="end">
          {measures.map((item) => (
            <MenuItem key={item} checked={item === measure} onSelect={() => onChoose(item)}>{resourceLabel(item)}</MenuItem>
          ))}
        </Menu>
      )}
    </SortHeader>
  );
}

export default function Queries({ report }: { report: Report }) {
  const workload = report.snapshot.workload;
  const storageEntries = workload?.queries.some(hasStorageEntries) ?? false;
  const selected = useStore((s) => s.query);
  const [selectedSort, setSort] = useState<SortKey>("share");
  const availableMeasures = useMemo(() =>
    RESOURCE_MEASURES.filter(metric => workload?.queries.some(query => resourceValue(query, metric) != null)), [workload]);
  const sort = isResourceMeasure(selectedSort) && !availableMeasures.includes(selectedSort) ? "share" : selectedSort;
  // The measure column shows one resource at a time; its header picks which, and sorting by it sorts by that one.
  const [chosenMeasure, setMeasure] = useState<ResourceMeasure | null>(null);
  const measure = isResourceMeasure(sort) ? sort : chosenMeasure && availableMeasures.includes(chosenMeasure) ? chosenMeasure : availableMeasures[0] ?? null;
  const [filter, setFilter] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);
  const tableRef = useRef<HTMLDivElement>(null);

  const deferredFilter = useDeferredValue(filter);
  const byId = useMemo(() => queryLookup(workload?.queries), [workload]);
  const entries = useMemo<QueryEntry[]>(() => (workload?.queries ?? []).map((query, position) => ({
    position,
    query,
    figures: figures(report, query),
    search: `${query.text} ${query.id} ${query.object_name ?? ""}`.toLowerCase(),
  })), [report, workload]);
  // A column of dashes says nothing: the trend shows only when some query has enough readings to draw one.
  const showTrend = useMemo(() => entries.some(({ query }) => hasSparkline(query, workload?.timeline)), [entries, workload]);
  const rows = useMemo(() => {
    const q = deferredFilter.trim().toLowerCase();
    return sortedBy(entries.filter((entry) => !q || entry.search.includes(q)), sort);
  }, [entries, sort, deferredFilter]);

  // Filtering can hide an ambiguous peer but cannot make the remaining ID safe for a plan request.
  const selectedQuery = byId(selected);
  const at = rows.findIndex((entry) => entry.query === selectedQuery);
  const currentIndex = selected !== null && !selectedQuery ? -1
    : at >= 0 ? at : rows.findIndex(({ query }) => byId(query.id));
  const current = rows[currentIndex]?.query;
  const pageStart = Math.floor(Math.max(currentIndex, 0) / PAGE_SIZE) * PAGE_SIZE;
  const pageRows = rows.slice(pageStart, pageStart + PAGE_SIZE);
  const regressed = useMemo(() => regressedQueryIds(report.findings), [report.findings]);

  const select = (index: number, step: 1 | -1 = 1) => {
    const start = Math.min(rows.length - 1, Math.max(0, index));
    for (let cursor = start; cursor >= 0 && cursor < rows.length; cursor += step) {
      const next = byId(rows[cursor]!.query.id);
      if (next) {
        openQuery(next.id);
        return;
      }
    }
  };
  const move = (delta: number) => select(currentIndex + delta, delta < 0 ? -1 : 1);
  useHotkeys({ j: () => move(1), k: () => move(-1), ArrowDown: () => move(1), ArrowUp: () => move(-1),
    PageDown: () => move(PAGE_SIZE), PageUp: () => move(-PAGE_SIZE), Home: () => select(0), End: () => select(rows.length - 1, -1),
    "/": () => searchRef.current?.focus() });

  useEffect(() => {
    tableRef.current?.querySelector("tr.selected")?.scrollIntoView({ block: "nearest" });
  }, [current?.id, pageStart, sort]);

  if (!workload) {
    return <QueryHistoryEmpty report={report} />;
  }

  // Per-day only over windows long enough to mean it; measured totals otherwise. A burst, or fewer runs than days, is
  // its count, with when it ran (`figures`).
  const rates = honest(report);
  const chooseMeasure = (item: ResourceMeasure) => {
    setMeasure(item);
    setSort(item);
  };

  return (
    <div className="split">
      <div className="pane">
        <div className="toolbar">
          <label className="search">
            <Search size={13} />
            <input ref={searchRef} value={filter} placeholder={t("ui.queries.filter")} aria-label={t("ui.queries.filter")} onChange={(e) => setFilter(e.target.value)} />
          </label>
          <span className="spacer" />
          <span className="muted queries-count">
            {rows.length === workload.query_count
              ? t("ui.queries.count_all", { n: workload.query_count, total: count(workload.query_count) })
              : t("ui.queries.count", { n: workload.query_count, shown: count(rows.length), total: count(workload.query_count) })}
          </span>
        </div>
        <div className="table-wrap" ref={tableRef}>
          <table className="grid queries-table">
            <thead>
              <tr>
                <SortHeader field="share" selected={sort} onSort={setSort} label={t("ui.queries.col.share")} />
                <th scope="col" className="col-query">{t("ui.queries.col.query")}</th>
                {showTrend && <th scope="col" className="col-trend" title={t("ui.queries.col.trend_title")}>{t("ui.queries.col.trend")}</th>}
                {measure && <MeasureHeader measure={measure} measures={availableMeasures} selected={sort} onSort={setSort} onChoose={chooseMeasure} />}
                {COLUMNS.map((c) => (
                  <SortHeader key={c.key} field={c.key} optional={c.optional} selected={sort} onSort={setSort}
                    label={columnLabel(c.key, storageEntries, rates.runsHeader)} title={columnTitle(c.key, storageEntries, rates)} />
                ))}
              </tr>
            </thead>
            <tbody>
              {pageRows.map(({ query: q, position, figures: f }) => {
                const addressable = byId(q.id) === q;
                return (
                  <tr key={position} aria-disabled={!addressable || undefined} className={`row ${q === current ? "selected" : ""}`} onClick={addressable ? () => openQuery(q.id) : undefined}>
                    <td>
                      <span className="sharecell" title={f.over ? t("ui.common.over", { over: f.over }) : undefined}>
                        <span className="bar">
                          <span style={{ width: `${Math.max(2, Math.sqrt(f.share) * 100)}%`, background: f.shareBand ? `var(--${f.shareBand})` : undefined }} />
                        </span>
                        <span className="num">{percent(f.share)}</span>
                      </span>
                    </td>
                    <td className="sqlcell col-query">
                      <QueryCell q={q} />
                    </td>
                    {showTrend && (
                      <td className="trendcell col-trend">
                        <Sparkline query={q} timeline={workload.timeline} alert={addressable && regressed.has(q.id)} />
                      </td>
                    )}
                    {measure && <td className="r">{formatResource(q, measure)}</td>}
                    <td className="r"><RunsCell f={f} perDay={rates.perDay} /></td>
                    <td className="r">{duration(f.mean)}</td>
                    <td className="r col-optional">{duration(q.max_time_ms)}</td>
                    <td className="r col-optional">{count(f.rowsPerRun)}</td>
                    <td className="r col-optional">{count(readsPerRun(q, f))}</td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
        {rows.length > PAGE_SIZE && (
          <nav className="toolbar query-pages" aria-label={t("ui.queries.pages")}>
            <span className="muted" aria-live="polite">{t("ui.queries.page_range", { from: pageStart + 1, to: Math.min(pageStart + PAGE_SIZE, rows.length), total: rows.length })}</span>
            <span className="spacer" />
            <button type="button" className="btn" disabled={pageStart === 0} onClick={() => select(pageStart - PAGE_SIZE)} aria-label={t("ui.queries.previous_page")}><ChevronLeft size={13} /> {t("ui.queries.previous")}</button>
            <button type="button" className="btn" disabled={pageStart + PAGE_SIZE >= rows.length} onClick={() => select(pageStart + PAGE_SIZE)} aria-label={t("ui.queries.next_page")}>{t("ui.queries.next")} <ChevronRight size={13} /></button>
          </nav>
        )}
      </div>
      <div className="pane">{current ? <QueryDetail key={`${report.snapshot.connection}:${report.snapshot.id}:${current.id}`} report={report} query={current} /> : <div className="empty">{t("ui.queries.no_match")}</div>}</div>
    </div>
  );
}

/** The statement, a few lines of it until asked for the rest. */
function Statement({ text, isCut }: { text: string; isCut: boolean | undefined }) {
  const [open, setOpen] = useState(false);
  const long = text.split("\n").length > 5 || text.length > 360;
  return (
    <section className="qd-statement">
      <div className={`codeblock qd-sql ${long && !open ? "clamped" : ""}`}>
        <Sql text={text} />
      </div>
      {long && (
        <button type="button" className="btn ghost small qd-sql-more" aria-expanded={open} onClick={() => setOpen((v) => !v)}>
          {open ? t("ui.queries.statement_less") : t("ui.queries.statement_more")}
        </button>
      )}
      <CutSqlNote isCut={isCut} />
    </section>
  );
}

function Metric({ value, label }: { value: string; label: string }) {
  return (
    <div className="qd-metric">
      <div className="qd-metric-value">{value}</div>
      <div className="qd-metric-label" title={label}>{label}</div>
    </div>
  );
}

/** The runs figure in the unit the table uses: a daily rate, the latest interval, or a count over the window. */
function runsMetric(stated: Figures, rates: Honest): { value: string; label: string } {
  const value = runsFigure(stated);
  if (stated.activity) return { value, label: t("ui.queries.metric.runs_observed") };
  if (stated.perDay) return { value, label: t("ui.queries.metric.runs_per_day") };
  if (stated.over || stated.said != null) return { value, label: t("ui.queries.metric.runs_count", { n: stated.runs }) };
  return { value, label: t("ui.queries.metric.runs_over", { suffix: rates.suffix }) };
}

/** Share, runs, average, slowest and per-run work, each a number over a short label. */
function QueryMetrics({ query, stated, rates, readsLabel }: { query: QueryStat; stated: Figures; rates: Honest; readsLabel: string }) {
  const runs = runsMetric(stated, rates);
  return (
    <div className="qd-metrics">
      <Metric value={percent(stated.share)} label={t("ui.queries.metric.share")} />
      <Metric value={runs.value} label={runs.label} />
      <Metric value={duration(stated.mean)} label={t("ui.queries.metric.average")} />
      <Metric value={duration(query.max_time_ms)} label={t("ui.queries.metric.slowest")} />
      {stated.rowsPerRun != null && <Metric value={count(stated.rowsPerRun)} label={t("ui.queries.metric.rows")} />}
      {stated.readsPerRun != null && <Metric value={count(stated.readsPerRun)} label={readsLabel} />}
    </div>
  );
}

/** How the figures above were counted: the window, the run burst, an interval too short for a rate. */
function CountingNotes({ stated, window }: { stated: Figures; window: string }) {
  const over = stated.over;
  const notes = [
    stated.said != null && <p key="said">{t("ui.queries.runs_said", { said: stated.said })}</p>,
    over && (
      <p key="over">
        {stated.activity
          ? stated.totals
            ? t("ui.queries.over.activity_totals", { over, totals: stated.totals, window })
            : t("ui.queries.over.activity", { over, window })
          : stated.totals
            ? t("ui.queries.over.all_totals", { over, totals: stated.totals, window })
            : t("ui.queries.over.all", { over, window })}
      </p>
    ),
    stated.activity && <p key="activity">{stated.activity.incomplete ? t("ui.queries.activity.evicted") : t("ui.queries.activity.short")}</p>,
    stated.activity && !over && <p key="cumulative">{t("ui.queries.activity.cumulative", { window })}</p>,
  ].filter(Boolean);
  return notes.length > 0 ? <AboutFold>{notes}</AboutFold> : null;
}

function RelatedFindings({ findings }: { findings: Finding[] }) {
  if (findings.length === 0) return null;
  return (
    <section>
      <h3>{t("ui.queries.findings")}</h3>
      {findings.map((f) => (
        <button type="button" key={f.id} className="frow" onClick={() => openFinding(f.id)}>
          <span className={`sev ${f.severity}`} />
          <span className="title">{f.title}</span>
          <span />
        </button>
      ))}
    </section>
  );
}

function RequestGroups({ requests }: { requests: NonNullable<QueryStat["requests"]> }) {
  return (
    <section>
      <h3>{t("ui.queries.requests.heading")}</h3>
      <p>{t("ui.queries.requests.summary", { requestCount: requests.requests, requests: count(requests.requests), repeatedCount: requests.repeated_requests, repeated: count(requests.repeated_requests), callCount: requests.most_calls, calls: count(requests.most_calls) })}</p>
      <AboutFold><p>{requests.sample_truncated ? t("ui.queries.requests.note_partial") : t("ui.queries.requests.note")}</p></AboutFold>
    </section>
  );
}

type Severity = "high" | "medium" | "low";

function worstSeverity(items: { severity: Severity }[]): Severity | null {
  if (items.some((i) => i.severity === "high")) return "high";
  if (items.some((i) => i.severity === "medium")) return "medium";
  return items.length ? "low" : null;
}

function QueryDetail({ report, query }: { report: Report; query: QueryStat }) {
  const w = report.snapshot.workload!;
  const engine = report.snapshot.server.engine;
  // Share, runs and average as the report states them: over Culprit's scans where they measured it, with the totals
  // since the source began counting beside them where those differ twofold.
  const stated = figures(report, query);
  const related = report.findings.filter((f) => f.queries.some((r) => r.id === query.id));
  const focus = related.flatMap((f) => f.queries.filter((r) => r.id === query.id).map((r) => r.plan_node)).find((n) => n != null) ?? null;
  const [tab, setTab] = useState<DetailTab>(rememberedTab);
  const [planId, setPlanId] = useState<string | null>(() => initialQueryPlanId(query));
  const insights = query.plan?.insights?.items ?? [];
  const worst = worstSeverity(insights);

  const choose = (next: DetailTab) => {
    if (next === "plan" && next !== tab) askForPlanRead([report.snapshot.connection, report.snapshot.id, query.id, planId, "plan"]);
    if (next !== "plan") retirePlanRead();
    setTab(next);
    rememberQueryTab(next);
  };
  useHotkeys({ p: () => choose(tab === "plan" ? "summary" : "plan") });

  const tabs: { tab: DetailTab; label: string; extra?: ReactNode }[] = [
    { tab: "summary", label: t("ui.queries.tab.summary") },
    { tab: "plan", label: t("ui.queries.tab.plan"), extra: insights.length > 0 ? <span className={`tab-count ${worst}`}>{insights.length}</span> : null },
  ];

  return (
    <div className="detail query-detail">
      <div className="qd-head">
        <div className="qd-title-row">
          <h2 className="qd-title" title={oneLine(query.text)}>{queryLabel(query) ?? t("ui.queries.untitled")}</h2>
          <OpenQueryInEditor engine={engine} query={query} />
        </div>
        <div className="qd-meta">
          {query.object_name && <span className="tag mono" title={query.object_name}>{query.object_name}</span>}
          <Id value={query.id} label={t("ui.queries.copy_id")} />
        </div>
        <div className="qd-tabs" role="tablist" aria-label={t("ui.queries.detail")} onKeyDown={tabListKeys}>
          {tabs.map((item) => (
            <button type="button" key={item.tab} role="tab" aria-selected={tab === item.tab} tabIndex={tab === item.tab ? 0 : -1}
              className={`qd-tab ${tab === item.tab ? "on" : ""}`} onClick={() => choose(item.tab)}>
              {item.label}
              {item.extra}
            </button>
          ))}
        </div>
      </div>
      <div className="qd-body">
        {tab === "summary" && (
          <>
            <Statement text={query.text} isCut={query.text_is_cut} />
            <section>
              <QueryMetrics query={query} stated={stated} rates={honest(report)} readsLabel={t(readLabels[statementMetrics(engine).reads])} />
              <CountingNotes stated={stated} window={windowPhrase(w)} />
            </section>
            <RelatedFindings findings={related} />
            {worst && (
              <button type="button" className={`plan-teaser ${worst}`} onClick={() => choose("plan")}>
                <span className="pt-label">{t("ui.queries.in_the_plan")}</span>
                <span className="pt-title">{insights[0]!.title}</span>
                <span className="pt-go">
                  {t("ui.queries.open_the_plan")} <span className="kbd">P</span>
                </span>
              </button>
            )}
            {w.timeline && query.trend && <QueryTrend query={query} timeline={w.timeline} onSince={compareSince} />}
            <RuntimeSpread query={query} engine={engine} windowed={w.windowed} product={report.snapshot.server.product} kind={workloadKind(w)} />
            {query.requests && <RequestGroups requests={query.requests} />}
            <QueryCostsPanel report={report} query={query} compileHistory={nativeCompileHistory(report, query)} />
            <NativeQueryWork query={query} target={report.snapshot.identity ?? null} />
          </>
        )}
        {tab === "plan" && <QueryPlans key={query.id} report={report} query={query} focus={focus} planId={planId} setPlanId={setPlanId} />}
      </div>
    </div>
  );
}

type PlanState = { status: "idle" } | { status: "loading" } | { status: "ready"; plan: Plan } | { status: "error"; error: ApiError; nativeDetail?: string };

/** A first or last seen time as recorded; sources that write no zone mean UTC. */
function recordedAt(text: string | null | undefined): string | null {
  if (!text) return null;
  return /[zZ]$|[+-]\d\d:?\d\d$/.test(text) ? text : `${text.replace(" ", "T")}Z`;
}

/** When a plan was in use: first to last seen where both are known, else when it was last seen. */
function VariantSeen({ variant }: { variant: PlanVariant }) {
  const first = recordedAt(variant.first_seen);
  const last = recordedAt(variant.last_seen);
  if (!last) return null;
  return (
    <span className="muted">
      {" · "}
      {first
        ? <TimedText message={key("ui.queries.variant_seen")} times={{ first, last }} />
        : <TimedText message={key("ui.queries.last_seen")} times={{ time: last }} />}
    </span>
  );
}

/** The plans a query used, one button each; the one that took the most time first. */
export function PlanVariants({ report, query, planId, onChoose }: { report: Report; query: QueryStat; planId: string | null; onChoose: (id: string | null) => void }) {
  const variants = query.plans;
  const cachedHistory = query.plan_history?.kind === "cache";
  if (variants.length < 2 && !(cachedHistory && variants.length > 0)) return null;
  return (
    <div className="plan-variants" role="group" aria-label={t("ui.queries.plans")}>
      {cachedHistory && <button type="button" className={`variant ${planId === null ? "on" : ""}`} aria-pressed={planId === null} onClick={() => onChoose(null)}>
        <span className="v-name">{t("ui.queries.current_estimate")}</span>
        <span className="v-stats">{t("ui.queries.current_estimate_detail")}</span>
      </button>}
      {variants.map((v, i) => (
        <button type="button" key={v.id} className={`variant ${planId === v.id ? "on" : ""}`} aria-pressed={planId === v.id} onClick={() => onChoose(v.id)}>
          <span className="v-name">
            {t("ui.queries.plan_name", { id: v.id })}
            {i === 0 && <span className="tag">{cachedHistory ? t("ui.queries.most_retained_time") : t("ui.queries.most_time")}</span>}
            <PlanForcingStatus isForced={v.is_forced} />
          </span>
          <span className="v-stats">
            {withElements(t("ui.queries.variant_stats", { duration: slot(0), n: v.executions, runs: count(v.executions) }), [
              <b key="avg" className={slowerPlan(report, query.id, v.id) ? "slow" : ""}>{duration(planMean(v))}</b>,
            ])}
            <VariantSeen variant={v} />
          </span>
        </button>
      ))}
      {query.plan_history && (
        <InfoTip label={t("ui.queries.about_plans")} text={[query.plan_history.source.text, query.plan_history.note.text]} />
      )}
    </div>
  );
}

/** A plan's average run. A plan without a counted run has none, and the 0 in its place measured nothing. */
function planMean(plan: PlanVariant | undefined): number | null {
  return plan && plan.executions > 0 ? plan.mean_time_ms : null;
}

/** Two of a statement's plans, the comparison's baseline first. That is the faster one, so the comparison reads "the
 * slow plan does X where the fast one does Y". Without two measured averages neither is the faster one, and the plan
 * that ran most is the baseline. The first plan named wins a tie. */
export function comparisonOrder(variants: PlanVariant[], first: string, second: string): [string, string] {
  const plan = (id: string) => variants.find((v) => v.id === id);
  const [a, b] = [planMean(plan(first)), planMean(plan(second))];
  const swap = a != null && b != null ? a > b : largestKnownFirst(plan(first)?.executions, plan(second)?.executions) > 0;
  return swap ? [second, first] : [first, second];
}

/** Every plan the engine kept for the query, its numbers, and the selected one drawn as a diagram or a tree. */
function QueryPlans(props: { report: Report; query: QueryStat; focus: number | null; planId: string | null; setPlanId: (id: string | null) => void }) {
  const { planKindLabel } = usePlanViewer();
  const { report, query, focus, planId, setPlanId } = props;
  const variants = query.plans;
  const cachedHistory = query.plan_history?.kind === "cache";
  const planQuery = cachedHistory && planId !== null ? undefined : query;
  const dominant = variants[0]?.id ?? null;
  const capturedId = query.plan_id ?? (query.plan_history?.kind !== "cache" && variants.length === 1 ? dominant : null);
  const [look, setLook] = useState<PlanLook>(rememberedLook);
  const [source, setSource] = useState<PlanSource>("plan");
  const connection = report.snapshot.connection;
  const [attempt, retry] = useState(0);
  const queryId = query.id;
  const reportId = report.snapshot.id;
  const selection = JSON.stringify([connection, reportId, queryId, planId, attempt]);
  const visiblePlan = useRef(source === "plan");
  visiblePlan.current = source === "plan";
  const requestPlan = (id: string | null) => {
    if (id === planId) return;
    retireComparison();
    askForPlanRead([connection, reportId, queryId, id, source]);
    setPlanId(id);
  };
  const capturedPlan = planId != null && query.plan_history?.captured_plan_id === planId && query.plan_history.captured_plan
    ? query.plan_history.captured_plan
    : query.plan && (planId === capturedId || (planId === null && (variants.length === 0 || cachedHistory))) ? query.plan : null;
  const initial: PlanState = capturedPlan ? { status: "ready", plan: capturedPlan } : { status: "loading" };
  const [loaded, setLoaded] = useState<{ selection: string; state: PlanState }>({ selection, state: initial });
  const state = loaded.selection === selection ? loaded.state : initial;

  useEffect(() => {
    const setPlan = (state: PlanState) => setLoaded({ selection, state });
    if (capturedPlan) {
      takePlanRead([connection, reportId, queryId, planId, "plan"]);
      setPlan({ status: "ready", plan: capturedPlan });
      return;
    }
    const owner = new AbortController();
    setPlan({ status: "loading" });
    let askedFor = false;
    queryPlanReads.read(async () => {
      const client = await api();
      if (owner.signal.aborted) throw owner.signal.reason;
      askedFor = visiblePlan.current && takePlanRead([connection, reportId, queryId, planId, "plan"]);
      return client.queryPlan(connection, queryId, planId, reportId, askedFor);
    }, owner.signal)
      .then((plan) => { if (!owner.signal.aborted) setPlan({ status: "ready", plan }); })
      .catch((failure) => {
        if (owner.signal.aborted) return;
        const { error, nativeDetail } = operationError(failure);
        setPlan({ status: "error", error, nativeDetail: askedFor && visiblePlan.current ? nativeDetail : undefined });
      });
    return () => owner.abort();
  }, [connection, queryId, planId, reportId, selection, capturedPlan]);

  const chooseLook = (next: PlanLook) => {
    setLook(next);
    rememberLook(next);
  };
  const [comparing, setComparing] = useState(false);
  const [comparisonFailure, setComparisonFailure] = useState<{ selection: string; error: ApiError; nativeDetail: string } | null>(null);
  const comparisonRequests = useRef(new LatestRequest()).current;
  const retireComparison = () => {
    comparisonRequests.invalidate();
    setComparisonFailure(null);
  };
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  // Plans opened in the Plans library are named by the statement (verb and table, no values), not by its id.
  const statement = queryLabel(query, { predicate: false }) ?? t("ui.queries.untitled");
  const origin = connection;
  const nameOf = (id: string | null) => (id ? t("ui.queries.plan_named", { id, query: statement }) : statement);
  const planOrigin = (id: string | null) => ({ connection, reportId, queryId, planId: id });
  const comparisonOrigin = (plan: Plan) => {
    const history = query.plan_history;
    if (history?.captured_plan === plan && history.captured_plan_id != null) return planOrigin(history.captured_plan_id);
    if (query.plan === plan) return planOrigin(null);
    return undefined;
  };

  /** The dominant plan next to the selected one, or the runner-up when the dominant one is selected (`comparisonOrder`). */
  const compareVariants = async () => {
    const other = planId && planId !== dominant ? planId : variants[1]?.id;
    if (!dominant || !other) return;
    const currentComparison = comparisonRequests.start();
    setComparisonFailure(null);
    setComparing(true);
    try {
      const client = await api();
      const load = (id: string) =>
        id === query.plan_history?.captured_plan_id && query.plan_history.captured_plan ? Promise.resolve(query.plan_history.captured_plan) : id === capturedId && query.plan ? Promise.resolve(query.plan) : state.status === "ready" && id === planId ? Promise.resolve(state.plan) : client.queryPlan(connection, query.id, id, report.snapshot.id, true);
      const order = comparisonOrder(variants, dominant, other);
      const [first, second] = await Promise.all([load(order[0]), load(order[1])]);
      if (!mounted.current) return;
      const side = (id: string, plan: Plan) => ({ plan, name: nameOf(id), origin, source: planOrigin(id), comparisonSource: comparisonOrigin(plan), query: query.plan_history?.kind === "cache" ? undefined : { ...query, plan_id: id } });
      compare(side(order[0], first), side(order[1], second));
    } catch (e) {
      const { error, nativeDetail } = operationError(e);
      toast(error.message);
      if (mounted.current && currentComparison() && nativeDetail !== undefined) {
        setComparisonFailure({ selection, error, nativeDetail });
      }
    } finally {
      setComparing(false);
    }
  };

  const comparisonError = comparisonFailure?.selection === selection ? comparisonFailure : null;
  const inlineError = comparisonError ?? (source === "plan" && state.status === "error" ? state : null);
  const retryRead = () => {
    if (comparisonError) {
      void compareVariants();
    } else {
      askForPlanRead([connection, reportId, queryId, planId, "plan"]);
      retry(n => n + 1);
    }
  };
  const selectedKind = state.status === "ready" ? state.plan.kind : capturedPlan?.kind;
  const sourceLabel = selectedKind === "compiled" || selectedKind === "generic"
    ? planKindLabel({ kind: selectedKind })
    : selectedKind === "actual" ? t("ui.queries.actual_plan")
    : evidencePresentation(report.snapshot.server.engine).retained_actual_plans
      ? (report.snapshot.workload ? workloadSource(report.snapshot.workload) : t("ui.queries.tab.plan"))
      : t("ui.queries.estimated_plan");
  const ready = source === "plan" && state.status === "ready" ? state.plan : null;
  const chooseSource = (next: PlanSource) => {
    if (next === source) return;
    retirePlanRead();
    if (next === "actual") askForPlanRead([connection, reportId, queryId, planId, "actual"]);
    setSource(next);
    retireComparison();
    if (next === "actual") setLoaded((previous) => previous.state.status === "error"
      ? { ...previous, state: { status: "error", error: previous.state.error } } : previous);
  };

  // Opening in Plans and comparing are occasional: they wait behind one menu at the end of the header line.
  const controls = (
    <>
      {measuresRuns(report.snapshot.server.engine) && <PlanSourceToggle value={source} onChange={chooseSource} />}
      <LookToggle look={look} onChange={chooseLook} />
      {(ready || variants.length > 1) && (
        <Menu label={t("ui.queries.plan_actions")} title={t("ui.queries.plan_actions")} triggerClassName="btn icon ghost" align="end"
          trigger={comparing ? <span className="spinner small" /> : <Ellipsis size={14} />}>
          {ready && (
            <MenuItem icon={<SquareArrowOutUpRight size={13} />}
              onSelect={() => addPlan(ready, nameOf(planId), origin, { source: planOrigin(planId), comparisonSource: comparisonOrigin(ready), query: planQuery ? { ...planQuery, plan_id: planId } : undefined })}>
              {t("ui.queries.open_in_plans")}
            </MenuItem>
          )}
          {variants.length > 1 && (
            <MenuItem icon={<GitCompareArrows size={13} />} disabled={comparing} onSelect={() => void compareVariants()}>
              {t("ui.queries.compare_plans")}
            </MenuItem>
          )}
        </Menu>
      )}
    </>
  );

  return (
    <section className="query-plans">
      <PlanVariants report={report} query={query} planId={planId} onChoose={requestPlan} />
      {source === "actual" && <LastActualRun connection={connection} engine={report.snapshot.server.engine} query={query} planId={planId} reportId={report.snapshot.id} look={look} actions={controls} />}
      {ready && <PlanSurface key={`${query.id}-${planId}`} plan={ready} query={planQuery ? { ...planQuery, plan_id: planId } : undefined} focus={planId === capturedId ? focus : null} look={look} actions={controls} kindLabel={sourceLabel} />}
      {source === "plan" && !ready && <PlanHead kindLabel={sourceLabel} actions={controls} />}
      {source === "plan" && state.status === "loading" && (
        <div className="empty query-plans-loading">
          <div className="spinner" />
          {t("ui.queries.loading_plan")}
        </div>
      )}
      {inlineError && (
        <div className="notice">
          <div>
            <b>{inlineError.error.code === "not_found" ? t("ui.queries.no_plan") : t("ui.queries.plan_read_failed")}</b> {inlineError.error.message}
            {inlineError.error.hint && <div className="muted">{inlineError.error.hint}</div>}
            <NativeErrorDetail text={inlineError.nativeDetail} />
            <button type="button" className="btn" onClick={retryRead}>{t("ui.common.try_again")}</button>
          </div>
        </div>
      )}
    </section>
  );
}
