import { sectionBody } from "../lib/report-sections";
import { extractNativeJobs } from "./job-evidence";
import { extractNativeActivityHistory, resolveNativeNodeHealthSummary } from "./health-evidence";
import { JobComparisonContext } from "./report-evidence";
import { GitCompareArrows, Search } from "lucide-react";
import { lazy, type ReactNode, Suspense, useEffect, useMemo, useRef, useState } from "react";
import type { Category } from "../gen/Category";
import type { ChangeRequest } from "../gen/ChangeRequest";
import type { Finding } from "../gen/Finding";
import type { Report } from "../gen/Report";
import { ago, byPeriod, bytes, count, duration, percent } from "../lib/format";
import { workloadReadNote, workloadSource, windowPhrase, windowUnknown } from "../lib/rates";
import { useHotkeys } from "../lib/hotkeys";
import { key, t, useLanguage } from "../lib/i18n";
import { changeRequest, setState, useDismissals, useStore } from "../lib/store";
import { planFlags, trendNote, WorkloadTrend } from "../components/Trends";
import { chartEvents } from "../components/ChangeTimeline";
import { MarkButton } from "../components/MarkButton";
import { useEvents } from "../lib/events";
import { ResourceFailure } from "../components/ResourceFailure";
import type { Flag, Range } from "../components/TimeChart";
import { CheckedFine } from "../components/CheckedFine";
import { WorkloadUnlock } from "../components/WorkloadUnlock";
import { HealthLine, WaitsVital, type WaitsTab } from "../components/Waits";
import { EngineBoundary } from "../components/EngineBoundary";
import { FindingDetail } from "./FindingDetail";
import { actionability, actionLabel, isActionable } from "../lib/findings";
import { can } from "../lib/engines";
import { queryHistoryEmptyState } from "../lib/query-history";
import { remember, rememberedChoice } from "../lib/prefs";

const CATEGORIES: Category[] = ["indexes", "queries", "maintenance", "configuration", "posture"];

function categoryLabel(category: Category): string {
  switch (category) {
    case "indexes":
      return t("ui.overview.category.indexes");
    case "queries":
      return t("ui.overview.category.queries");
    case "maintenance":
      return t("ui.overview.category.maintenance");
    case "configuration":
      return t("ui.overview.category.configuration");
    case "posture":
      return t("ui.overview.category.posture");
  }
}

/** One chip per category that has findings, counted from the list itself so a chip's number is what it shows. */
function categoryCounts(findings: Finding[]): { category: Category; count: number }[] {
  return CATEGORIES.map((category) => ({ category, count: findings.filter((f) => f.category === category).length })).filter((c) => c.count > 0);
}

// The waits and "What changed" panels load on first use, so Overview's first paint stays as light as before.
const WaitsPanel = lazy(() => import("./ReportWaits"));
const WhatChanged = lazy(() => import("../components/WhatChanged"));

/** Compare everything since `at` (a plan change, a deploy) with the same length of time before it. */
export function compareSince(at: number): void {
  setState({ view: "overview", changes: changeRequest({ since: new Date(at).toISOString() }) });
}

/** The recent period a request asks for, to show on the chart. */
function requestedRange(request: ChangeRequest | null, end: number): Range | null {
  if (!request) return null;
  if (request.recent_start && request.recent_end) return { from: Date.parse(request.recent_start), to: Date.parse(request.recent_end) };
  if (request.since) return { from: Date.parse(request.since), to: end };
  if (request.recent_hours) return { from: end - request.recent_hours * 3_600_000, to: end };
  return null;
}

export function Overview({ report }: { report: Report }) {
  const language = useLanguage();
  const selected = useStore((s) => s.finding);
  const { dismissed } = useDismissals(report);
  const changes = useStore((s) => s.changes);
  const [category, setCategory] = useState<Category | "all">("all");
  const [filter, setFilter] = useState("");
  const [showDismissed, setShowDismissed] = useState(false);
  const [showContext, setShowContext] = useState(false);
  const searchRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLDivElement>(null);
  const [waits, setWaits] = useState<{ tab: WaitsTab; category?: string } | null>(null);
  const openWaits = (tab: WaitsTab, category?: string) => setWaits({ tab, category });

  const visible = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return report.findings.filter((f) => {
      if (!showContext && !q && !isActionable(f) && f.id !== selected) return false;
      if (category !== "all" && f.category !== category) return false;
      if (!showDismissed && dismissed.has(f.id)) return false;
      if (!q) return true;
      return `${f.title} ${f.subject.name} ${f.id}`.toLowerCase().includes(q);
    });
  }, [report.findings, category, filter, dismissed, showDismissed, showContext, selected]);

  const dismissedCount = report.findings.filter((f) => dismissed.has(f.id)).length;
  // Chips count what their filter would list: dismissed findings only while they're shown.
  const listed = showDismissed ? report.findings : report.findings.filter((f) => !dismissed.has(f.id));
  const noOpportunities = listed.length > 0 && !listed.some(isActionable);
  const contextCount = listed.filter((f) => !isActionable(f)).length;
  const counted = showContext ? listed : listed.filter((f) => isActionable(f) || f.id === selected);
  const current = report.findings.find((f) => f.id === selected) ?? visible[0] ?? null;
  // A source that keeps running totals (pg_stat_statements) is dated by Culprit's scans: the first one bounds when a
  // statement that hasn't run since last ran.
  const firstScan = report.snapshot.workload && !report.snapshot.workload.windowed ? (report.snapshot.workload.timeline?.starts[0] ?? null) : null;

  const move = (delta: number) => {
    if (visible.length === 0) return;
    const index = Math.max(0, visible.findIndex((f) => f.id === current?.id));
    const next = visible[Math.min(visible.length - 1, Math.max(0, index + delta))];
    if (next) setState({ finding: next.id });
  };

  useHotkeys({
    j: () => move(1),
    k: () => move(-1),
    ArrowDown: () => move(1),
    ArrowUp: () => move(-1),
    "/": () => searchRef.current?.focus(),
    // `c` copies the selected finding's fix; `v` reads "recent vs baseline".
    ...(can(report.snapshot.server.engine, "periods") ? { v: () => setState({ changes: changeRequest() }) } : {}),
  }, !waits && !changes);

  useEffect(() => {
    listRef.current?.querySelector(".frow.selected")?.scrollIntoView({ block: "nearest" });
  }, [current?.id]);

  return (
    <div className="overview">
      <div className="ov-list">
        <Header report={report} onOpenWaits={openWaits} changes={changes} />
        <div className="filters">
          <button type="button" className={`chip ${category === "all" ? "on" : ""}`} onClick={() => setCategory("all")}>
            {t("ui.overview.all")} <span className="n">{counted.length}</span>
          </button>
          {categoryCounts(counted).map((c) => (
            <button type="button" key={c.category} className={`chip ${category === c.category ? "on" : ""}`} onClick={() => setCategory(c.category)}>
              {categoryLabel(c.category)} <span className="n">{c.count}</span>
            </button>
          ))}
          <label className="search">
            <Search size={13} />
            <input
              ref={searchRef}
              value={filter}
              placeholder={t("ui.overview.filter")}
              onChange={(e) => setFilter(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Escape") {
                  setFilter("");
                  e.currentTarget.blur();
                }
              }}
            />
          </label>
        </div>
        <div className="list" ref={listRef}>
          <WorkloadUnlock report={report} readNote={workloadReadNote} />
          {visible.map((f, i) => (
            <div key={f.id}>
              {(!visible[i - 1] || actionLabel(f) !== actionLabel(visible[i - 1]!)) && (
                <div className="group-label eyebrow" >
                  {actionability(f) === "optional-improvement" ? t("ui.overview.optional_improvements") : actionLabel(f)}
                </div>
              )}
              <FindingRow finding={f} selected={f.id === current?.id} dismissed={dismissed.has(f.id)} firstScan={firstScan} />
            </div>
          ))}
          {visible.length === 0 && (
            <div className="empty ov-empty">
              <h3>{noOpportunities ? t("ui.overview.empty.no_opportunities") : report.findings.length === 0 ? t("ui.overview.empty.nothing") : t("ui.overview.empty.no_match")}</h3>
              <p>{noOpportunities ? t("ui.overview.empty.no_opportunities_detail") : report.findings.length === 0 ? t("ui.overview.empty.nothing_detail") : t("ui.overview.empty.no_match_detail")}</p>
            </div>
          )}
          {contextCount > 0 && (
            <button type="button" className="btn ghost ov-list-toggle" onClick={() => setShowContext((v) => !v)}>
              {showContext ? t("ui.overview.hide_context", { count: String(contextCount) }) : t("ui.overview.show_context", { count: String(contextCount) })}
            </button>
          )}
          {dismissedCount > 0 && (
            <button type="button" className="btn ghost ov-list-toggle" onClick={() => setShowDismissed((v) => !v)}>
              {showDismissed ? t("ui.overview.hide_dismissed", { count: String(dismissedCount) }) : t("ui.overview.show_dismissed", { count: String(dismissedCount) })}
            </button>
          )}
          {report.locked.length > 0 && <Locked report={report} />}
          <CheckedFine report={report} />
        </div>
      </div>
      {waits && (
        <Suspense fallback={null}>
          <WaitsPanel report={report} initialTab={waits.tab} initialCategory={waits.category} onClose={() => setWaits(null)} />
        </Suspense>
      )}
      {changes ? (
        <Suspense fallback={<div className="wc" />}>
          <WhatChanged report={report} request={changes} onClose={() => setState({ changes: null })}
            jobComparison={<JobComparisonContext evidence={extractNativeJobs(report.snapshot)} report={sectionBody(report, "shared", "job_history")} />} />
        </Suspense>
      ) : current ? (
        <EngineBoundary key={JSON.stringify([report.snapshot.connection, report.snapshot.id, current.id, language])}><FindingDetail report={report} finding={current} /></EngineBoundary>
      ) : (
        <div className="empty">
          <h3>{t("ui.overview.select")}</h3>
        </div>
      )}
    </div>
  );
}

function Header({
  report,
  onOpenWaits,
  changes,
}: {
  report: Report;
  onOpenWaits: (tab: WaitsTab, category?: string) => void;
  changes: ChangeRequest | null;
}) {
  const { snapshot, summary } = report;
  const w = snapshot.workload;
  const compare = () => setState({ changes: changeRequest() });
  const end = w?.timeline ? Date.parse(w.timeline.end) : Date.now();
  const start = w?.timeline?.starts[0] ? Date.parse(w.timeline.starts[0]) : NaN;
  // Marks, schema and settings changes, restarts and cloud throttling on a lane under the chart.
  const { log, error, retry } = useEvents(w?.timeline ? snapshot.connection : null, start, end, snapshot.id);
  const events = useMemo(
    () =>
      chartEvents(log?.events ?? [], (r) =>
        setState({
          changes: r.to
            ? changeRequest({ recent_start: new Date(r.from).toISOString(), recent_end: new Date(r.to).toISOString() })
            : changeRequest({ since: new Date(r.from).toISOString() }),
        }),
      ),
    [log],
  );
  const flags: Flag[] = w ? planFlags(w, compareSince) : [];
  if (changes?.since) flags.push({ at: Date.parse(changes.since), label: t("ui.overview.since_flag"), tone: "anchor" });
  const hours = w?.window_hours ?? null;
  const daily = summary.workload_assessment?.per_day;
  const emptyHistory = queryHistoryEmptyState(report);
  const span = !w
    ? ""
    : hours == null
      ? windowPhrase(w)
      : w.log != null
      ? windowUnknown(w)
        ? t("ui.overview.span.log", { log: w.log })
        : t("ui.overview.span.log_over", { log: w.log, span: compactSpan(hours) })
      : w.windowed
        ? byPeriod(hours, { day: key("ui.overview.span.last_days"), hour: key("ui.overview.span.last_hours"), minute: key("ui.overview.span.last_minutes") })
        : t("ui.overview.span.since_reset", { span: compactSpan(hours) });
  return (
    <div className="ov-head">
      <h2>
        {t("ui.overview.opportunities", { n: summary.opportunities, count: String(summary.opportunities) })}
      </h2>
      <p>{headlineTail(report)}</p>
      <div className="vitals">
        <div className="vital">
          <div className="label">{daily ? t("ui.overview.db_time_per_day") : t("ui.overview.db_time")}</div>
          <div className="value">{w ? duration(daily?.time_ms ?? w.total_time_ms) : "—"}</div>
          <div className="hint" title={w ? t("ui.overview.workload_title", { queryCount: w.query_count, queries: count(w.query_count), runCount: w.total_executions, runs: count(w.total_executions), span }) : undefined}>
            {w
              ? !daily
                ? span
                : t("ui.overview.workload_hint", { span, queryCount: w.query_count, queries: count(w.query_count), runCount: daily.runs, runs: count(daily.runs) })
              : emptyHistory?.kind === "choose-group" ? emptyHistory.detail : t("ui.overview.no_workload")}
          </div>
        </div>
        <WaitsVital report={report} onOpen={onOpenWaits} activity={extractNativeActivityHistory(report.snapshot)} />
        <div className="vital">
          <div className="label">{t("common.metric.size")}</div>
          <div className="value">{bytes(snapshot.server.database_size_bytes)}</div>
          <div className="hint">
            {t("ui.overview.schema_counts", {
              tableCount: snapshot.tables.length,
              tables: String(snapshot.tables.length),
              indexCount: snapshot.indexes.length,
              indexes: String(snapshot.indexes.length),
            })}
          </div>
        </div>
      </div>
      <HealthLine report={report} onOpen={onOpenWaits} nodeSummary={resolveNativeNodeHealthSummary(report.snapshot)} />
      <ResourceFailure error={error} retry={retry} />
      {w?.timeline && w.timeline.starts.length >= 2 ? (
        <TrendFold>
          <WorkloadTrend
          timeline={w.timeline}
          windowStart={w.window_start}
          flags={flags}
          onSelect={(range) =>
            setState({ changes: changeRequest({ recent_start: new Date(range.from).toISOString(), recent_end: new Date(range.to).toISOString() }) })
          }
          selection={requestedRange(changes, end)}
          onCompare={compare}
          events={events}
          actions={<MarkButton connection={snapshot.connection} />}
          />
        </TrendFold>
      ) : w && trendNote(w) && can(snapshot.server.engine, "periods") ? (
        <p className="trend-note">
          {trendNote(w)}{" "}
          <button type="button" className="link-button" onClick={compare} title={t("ui.common.compare_periods", { key: "V" })}>
            <GitCompareArrows size={12} /> {t("ui.common.what_changed")}
          </button>
        </p>
      ) : null}
    </div>
  );
}

const TREND_KEY = "culprit.findings.trend";

/** The database-time chart, on request: the Dashboard shows it, and here the findings come first. Remembered. */
function TrendFold({ children }: { children: ReactNode }) {
  const [open, setOpen] = useState(() => rememberedChoice(TREND_KEY, "closed", ["open", "closed"]) === "open");
  return (
    <details
      className="ov-trend"
      open={open}
      onToggle={(e) => {
        const next = e.currentTarget.open;
        setOpen(next);
        remember(TREND_KEY, next ? "open" : "closed");
      }}
    >
      <summary>{t("ui.overview.trend")}</summary>
      {open && children}
    </details>
  );
}

/** "2 min", "5 h", "3 days": short enough for a card's hint line. */
function compactSpan(hours: number): string {
  if (hours >= 47) {
    const days = Math.round(hours / 24);
    return t("ui.overview.span.days", { n: days, count: String(days) });
  }
  if (hours >= 1.5) return t("ui.overview.span.hours", { count: String(Math.round(hours)) });
  return t("ui.overview.span.minutes", { count: String(Math.max(1, Math.round(hours * 60))) });
}

function headlineTail(report: Report): string {
  const empty = queryHistoryEmptyState(report);
  if (empty?.kind === "choose-group") return empty.detail;
  const w = report.snapshot.workload;
  if (report.summary.takeaway) return report.summary.takeaway;
  const span = w ? windowPhrase(w) : "";
  if (report.summary.opportunities === 0) return w ? t("ui.overview.headline.nothing_over", { span }) : t("ui.overview.headline.nothing");
  if (w) return t("ui.overview.headline.based_on", { source: workloadSource(w), span });
  return t("ui.overview.headline.no_workload");
}

/** When an inactive finding's statements last ran. Unchanged since Culprit's first scan, that scan is only the latest
 * they can have run: they may have stopped long before, so it isn't "last ran". */
function lastRan(lastSeen: string, firstScan: string | null): string {
  const first = firstScan != null ? Date.parse(firstScan) : NaN;
  if (Math.abs(first - Date.parse(lastSeen)) < 1000) return t("ui.overview.not_run_since_first_scan", { ago: ago(firstScan) });
  return t("ui.overview.last_ran", { ago: ago(lastSeen) });
}

/** What a row adds to its title. The group heading says how much it matters, the filter chips its category, the bar
 * its share of database time; the row says when it stopped, what it is about, and its impact when there's no share. */
function rowFacts(finding: Finding, firstScan: string | null): string[] {
  const facts: string[] = [];
  if (finding.inactive && finding.last_seen) facts.push(lastRan(finding.last_seen, firstScan));
  if (finding.impact.db_time_share == null && finding.impact.label) facts.push(finding.impact.label);
  if (finding.subject.kind !== "query") facts.push(finding.subject.name);
  return facts;
}

/** Dismissed rows are set aside; information and history rows are quieter, never faded like dismissed ones. */
function rowTone(finding: Finding, dismissed: boolean): string {
  if (dismissed) return "dismissed";
  return isActionable(finding) ? "" : "context";
}

function FindingRow({ finding, selected, dismissed, firstScan }: { finding: Finding; selected: boolean; dismissed: boolean; firstScan: string | null }) {
  const share = finding.impact.db_time_share;
  const fill = share != null ? Math.sqrt(share) : finding.impact.score / 100;
  const facts = rowFacts(finding, firstScan);
  return (
    <button type="button"
      className={`frow ${selected ? "selected" : ""} ${rowTone(finding, dismissed)}`}
      onClick={() => setState({ finding: finding.id, changes: null })}
    >
      <span className={`sev ${isActionable(finding) ? finding.severity : "low"}`} />
      <span className="title">{finding.title}</span>
      <span className="impact">
        <span className="v">{share != null ? percent(share) : ""}</span>
        <span className="bar">
          <span style={{ width: `${Math.max(4, Math.min(100, fill * 100))}%`, background: `var(--${isActionable(finding) ? finding.severity : "low"})` }} />
        </span>
      </span>
      {facts.length > 0 && (
        <span className="meta" title={facts.join(" · ")}>
          {facts.map((fact) => (
            <span key={fact}>{fact}</span>
          ))}
        </span>
      )}
    </button>
  );
}

function Locked({ report }: { report: Report }) {
  const [missing] = report.snapshot.server.missing;
  return (
    <div className="notice ov-locked">
      <div>
        <b>{t("ui.overview.locked", { n: report.locked.length, count: String(report.locked.length) })}</b>{" "}
        {t("ui.overview.locked_needs", {
          n: report.locked.length,
          checks: report.locked.map((l) => l.check.title).join(", "),
          missing: [...new Set(report.locked.flatMap((l) => l.missing))].join(", "),
        })}{" "}
        {(missing?.fix || missing?.action) && <span className="muted">{missing.reason.text}</span>}
      </div>
    </div>
  );
}
