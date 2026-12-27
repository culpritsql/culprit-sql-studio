import { Sql } from "@culpritsql/plan-viewer";
import { useState, type ReactNode } from "react";
import { CutSqlNote } from "../../components/CutSqlNote";
import { OpenQueryInEditor } from "../../components/OpenQueryInEditor";
import { QueryCostsPanel } from "../../components/QueryCostsPanel";
import { RuntimeSpread } from "../../components/RuntimeSpread";
import { QueryTrend } from "../../components/Trends";
import { AboutFold } from "../../components/ui/AboutFold";
import { Id } from "../../components/ui/Id";
import type { Finding } from "../../gen/Finding";
import type { Report } from "../../gen/Report";
import { statementMetrics } from "../../lib/engines";
import { count, duration, oneLine, percent } from "../../lib/format";
import { useHotkeys } from "../../lib/hotkeys";
import { key, t } from "../../lib/i18n";
import { tabListKeys } from "../../lib/keys";
import { compareSince, openFinding } from "../../lib/navigation";
import { queryLabel } from "../../lib/query-label";
import { askForPlanRead, retirePlanRead } from "../../lib/query-plan-reads";
import { type DetailTab, initialQueryPlanId, rememberedTab, rememberQueryTab } from "../../lib/query-tabs";
import { type Figures, figures, type Honest, honest, windowPhrase, workloadKind } from "../../lib/rates";
import type { QueryStat } from "../../lib/report-workload";
import { NativeQueryWork, nativeCompileHistory } from "../engine-panels";
import { runsFigure } from "../query-measurements";
import { QueryPlans } from "./QueryPlans";

const readLabels = {
  pages: key("ui.queries.metric.pages_read"),
  rows_examined: key("ui.queries.metric.rows_examined"),
  rows_read: key("ui.queries.metric.rows_read"),
};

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
      <p>
        {t("ui.queries.requests.summary", {
          requestCount: requests.requests,
          requests: count(requests.requests),
          repeatedCount: requests.repeated_requests,
          repeated: count(requests.repeated_requests),
          callCount: requests.most_calls,
          calls: count(requests.most_calls),
        })}
      </p>
      <AboutFold>
        <p>{requests.sample_truncated ? t("ui.queries.requests.note_partial") : t("ui.queries.requests.note")}</p>
      </AboutFold>
    </section>
  );
}

type Severity = "high" | "medium" | "low";

function worstSeverity(items: { severity: Severity }[]): Severity | null {
  if (items.some((i) => i.severity === "high")) return "high";
  if (items.some((i) => i.severity === "medium")) return "medium";
  return items.length ? "low" : null;
}

export function QueryDetail({ report, query }: { report: Report; query: QueryStat }) {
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
    {
      tab: "plan",
      label: t("ui.queries.tab.plan"),
      extra: insights.length > 0 ? <span className={`tab-count ${worst}`}>{insights.length}</span> : null,
    },
  ];

  return (
    <div className="detail query-detail">
      <div className="qd-head">
        <div className="qd-title-row">
          <h2 className="qd-title" title={oneLine(query.text)}>
            {queryLabel(query) ?? t("ui.queries.untitled")}
          </h2>
          <OpenQueryInEditor engine={engine} query={query} />
        </div>
        <div className="qd-meta">
          {query.object_name && (
            <span className="tag mono" title={query.object_name}>
              {query.object_name}
            </span>
          )}
          <Id value={query.id} label={t("ui.queries.copy_id")} />
        </div>
        <div className="qd-tabs" role="tablist" aria-label={t("ui.queries.detail")} onKeyDown={tabListKeys}>
          {tabs.map((item) => (
            <button
              type="button"
              key={item.tab}
              role="tab"
              aria-selected={tab === item.tab}
              tabIndex={tab === item.tab ? 0 : -1}
              className={`qd-tab ${tab === item.tab ? "on" : ""}`}
              onClick={() => choose(item.tab)}
            >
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
              <QueryMetrics
                query={query}
                stated={stated}
                rates={honest(report)}
                readsLabel={t(readLabels[statementMetrics(engine).reads])}
              />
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
            <RuntimeSpread
              query={query}
              engine={engine}
              windowed={w.windowed}
              product={report.snapshot.server.product}
              kind={workloadKind(w)}
            />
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
