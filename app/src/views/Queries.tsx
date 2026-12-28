import { ChevronLeft, ChevronRight, Search } from "lucide-react";
import { useDeferredValue, useEffect, useMemo, useRef, useState } from "react";
import { QueryHistoryEmpty } from "../components/QueryHistoryEmpty";
import { hasSparkline, Sparkline } from "../components/Trends";
import type { Report } from "../gen/Report";
import { regressedQueryIds } from "../lib/findings";
import { count, duration, percent } from "../lib/format";
import { useHotkeys } from "../lib/hotkeys";
import { t } from "../lib/i18n";
import { largestKnownFirst } from "../lib/known-order";
import { openQuery } from "../lib/navigation";
import { type Figures, figures, honest } from "../lib/rates";
import { type QueryStat, queryLookup } from "../lib/report-workload";
import { useStore } from "../lib/store";
import {
  formatResource,
  hasStorageEntries,
  isResourceMeasure,
  RESOURCE_MEASURES,
  type ResourceMeasure,
  readsPerRun,
  resourceValue,
} from "./query-measurements";
import { QueryDetail } from "./queries/QueryDetail";
import {
  COLUMNS,
  columnLabel,
  columnTitle,
  MeasureHeader,
  QueryCell,
  RunsCell,
  SortHeader,
  type SortKey,
} from "./queries/QueryTableColumns";
import "./queries.css";

export { comparisonOrder, PlanVariants } from "./queries/PlanVariants";

const PAGE_SIZE = 100;
type QueryEntry = { position: number; query: QueryStat; figures: Figures; search: string };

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

export default function Queries({ report }: { report: Report }) {
  const workload = report.snapshot.workload;
  const storageEntries = workload?.queries.some(hasStorageEntries) ?? false;
  const selected = useStore((s) => s.query);
  const [selectedSort, setSort] = useState<SortKey>("share");
  const availableMeasures = useMemo(
    () => RESOURCE_MEASURES.filter((metric) => workload?.queries.some((query) => resourceValue(query, metric) != null)),
    [workload],
  );
  const sort = isResourceMeasure(selectedSort) && !availableMeasures.includes(selectedSort) ? "share" : selectedSort;
  // The measure column shows one resource at a time; its header picks which, and sorting by it sorts by that one.
  const [chosenMeasure, setMeasure] = useState<ResourceMeasure | null>(null);
  const measure = isResourceMeasure(sort)
    ? sort
    : chosenMeasure && availableMeasures.includes(chosenMeasure)
      ? chosenMeasure
      : availableMeasures[0] ?? null;
  const [filter, setFilter] = useState("");
  const searchRef = useRef<HTMLInputElement>(null);
  const tableRef = useRef<HTMLDivElement>(null);

  const deferredFilter = useDeferredValue(filter);
  const byId = useMemo(() => queryLookup(workload?.queries), [workload]);
  const entries = useMemo<QueryEntry[]>(
    () =>
      (workload?.queries ?? []).map((query, position) => ({
        position,
        query,
        figures: figures(report, query),
        search: `${query.text} ${query.id} ${query.object_name ?? ""}`.toLowerCase(),
      })),
    [report, workload],
  );
  // A column of dashes says nothing: the trend shows only when some query has enough readings to draw one.
  const showTrend = useMemo(() => entries.some(({ query }) => hasSparkline(query, workload?.timeline)), [entries, workload]);
  const rows = useMemo(() => {
    const q = deferredFilter.trim().toLowerCase();
    return sortedBy(
      entries.filter((entry) => !q || entry.search.includes(q)),
      sort,
    );
  }, [entries, sort, deferredFilter]);

  // Filtering can hide an ambiguous peer but cannot make the remaining ID safe for a plan request.
  const selectedQuery = byId(selected);
  const at = rows.findIndex((entry) => entry.query === selectedQuery);
  const currentIndex = selected !== null && !selectedQuery ? -1 : at >= 0 ? at : rows.findIndex(({ query }) => byId(query.id));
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
  useHotkeys({
    j: () => move(1),
    k: () => move(-1),
    ArrowDown: () => move(1),
    ArrowUp: () => move(-1),
    PageDown: () => move(PAGE_SIZE),
    PageUp: () => move(-PAGE_SIZE),
    Home: () => select(0),
    End: () => select(rows.length - 1, -1),
    "/": () => searchRef.current?.focus(),
  });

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
            <input
              ref={searchRef}
              value={filter}
              placeholder={t("ui.queries.filter")}
              aria-label={t("ui.queries.filter")}
              onChange={(e) => setFilter(e.target.value)}
            />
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
                <th scope="col" className="col-query">
                  {t("ui.queries.col.query")}
                </th>
                {showTrend && (
                  <th scope="col" className="col-trend" title={t("ui.queries.col.trend_title")}>
                    {t("ui.queries.col.trend")}
                  </th>
                )}
                {measure && (
                  <MeasureHeader measure={measure} measures={availableMeasures} selected={sort} onSort={setSort} onChoose={chooseMeasure} />
                )}
                {COLUMNS.map((c) => (
                  <SortHeader
                    key={c.key}
                    field={c.key}
                    optional={c.optional}
                    selected={sort}
                    onSort={setSort}
                    label={columnLabel(c.key, storageEntries, rates.runsHeader)}
                    title={columnTitle(c.key, storageEntries, rates)}
                  />
                ))}
              </tr>
            </thead>
            <tbody>
              {pageRows.map(({ query: q, position, figures: f }) => {
                const addressable = byId(q.id) === q;
                return (
                  <tr
                    key={position}
                    aria-disabled={!addressable || undefined}
                    className={`row ${q === current ? "selected" : ""}`}
                    onClick={addressable ? () => openQuery(q.id) : undefined}
                  >
                    <td>
                      <span className="sharecell" title={f.over ? t("ui.common.over", { over: f.over }) : undefined}>
                        <span className="bar">
                          <span
                            style={{
                              width: `${Math.max(2, Math.sqrt(f.share) * 100)}%`,
                              background: f.shareBand ? `var(--${f.shareBand})` : undefined,
                            }}
                          />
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
                    <td className="r">
                      <RunsCell f={f} perDay={rates.perDay} />
                    </td>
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
            <span className="muted" aria-live="polite">
              {t("ui.queries.page_range", { from: pageStart + 1, to: Math.min(pageStart + PAGE_SIZE, rows.length), total: rows.length })}
            </span>
            <span className="spacer" />
            <button
              type="button"
              className="btn"
              disabled={pageStart === 0}
              onClick={() => select(pageStart - PAGE_SIZE)}
              aria-label={t("ui.queries.previous_page")}
            >
              <ChevronLeft size={13} /> {t("ui.queries.previous")}
            </button>
            <button
              type="button"
              className="btn"
              disabled={pageStart + PAGE_SIZE >= rows.length}
              onClick={() => select(pageStart + PAGE_SIZE)}
              aria-label={t("ui.queries.next_page")}
            >
              {t("ui.queries.next")} <ChevronRight size={13} />
            </button>
          </nav>
        )}
      </div>
      <div className="pane">
        {current ? (
          <QueryDetail key={`${report.snapshot.connection}:${report.snapshot.id}:${current.id}`} report={report} query={current} />
        ) : (
          <div className="empty">{t("ui.queries.no_match")}</div>
        )}
      </div>
    </div>
  );
}
