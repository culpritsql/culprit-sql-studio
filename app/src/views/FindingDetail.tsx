import { actionLabel, isActionable } from "../lib/findings";
import { ArrowUpRight, Bot, Copy, EyeOff, Flame, History, SquarePen } from "lucide-react";
import { useLayoutEffect, useMemo, useRef, useState } from "react";
import { SignalEvidence } from "./report-evidence";
import { CachedGrantStatement } from "./engine-panels";
import { FindingShareMenu, VerifyButton, VerifyResult, useVerify } from "../components/FindingShare";
import {
  estRows,
  usePlanViewer,
  Prose,
  rowsOut,
  shortPredicate,
  Sql,
  stepShare,
} from "@culpritsql/plan-viewer";
import { PlanView } from "../components/PlanView";
import { queryLookup, type QueryStat } from "../lib/report-workload";
import type { Finding } from "../gen/Finding";
import type { Plan } from "../gen/Plan";
import type { PlanNode } from "../gen/PlanNode";
import type { Report } from "../gen/Report";
import { api } from "../lib/api";
import { ago, count, duration, findingMetric, percent, rowCount } from "../lib/format";
import { useHotkeys } from "../lib/hotkeys";
import { t, useLanguage } from "../lib/i18n";
import { splitLead } from "../lib/finding-summary";
import { aboutThePlan, doesRealWork, hottestStep, rowsRead } from "../lib/plan-format";
import { figures } from "../lib/rates";
import { toast, useDismissals } from "../lib/store";
import { openEditor, openQuery } from "../lib/navigation";
import { copyAndTell } from "../lib/clipboard";
import { useCanOpenFixInEditor } from "../components/OpenFixInEditor";
import { can } from "../lib/engines";
import { slot, withElements } from "../lib/message-parts";
import type { Metric } from "../gen/Metric";
import "./finding-detail.css";

function confidenceLabel(confidence: Finding["confidence"]): string {
  switch (confidence) {
    case "high":
      return t("ui.finding_detail.confidence.high");
    case "medium":
      return t("ui.finding_detail.confidence.medium");
    case "low":
      return t("ui.finding_detail.confidence.low");
  }
}

function severityLabel(severity: Finding["severity"]): string {
  switch (severity) {
    case "high":
      return t("ui.finding_detail.severity.high");
    case "medium":
      return t("ui.finding_detail.severity.medium");
    case "low":
      return t("ui.finding_detail.severity.low");
  }
}

export function FindingDetail({ report, finding }: { report: Report; finding: Finding }) {
  const { dismissed: hidden, toggle } = useDismissals(report);
  const dismissed = hidden.has(finding.id);
  const rows = report.snapshot.workload?.queries;
  const byId = useMemo(() => queryLookup(rows), [rows]);
  const queries = finding.queries
    .map((ref) => ({ ref, query: byId(ref.id) }))
    .filter((x): x is { ref: (typeof finding.queries)[number]; query: QueryStat } => !!x.query);
  const [showPlan, setShowPlan] = useState(false);
  const verify = useVerify(report, finding);
  const firstWithPlan = queries.find((q) => q.query.plan);

  const copyFix = async () => {
    if (!finding.fix?.sql) return toast(t("ui.finding_detail.no_script"));
    await copyAndTell(finding.fix.sql, t("ui.finding_detail.fix_copied"));
  };
  const copyBrief = async () => {
    const brief = await (await api()).brief(report.snapshot.connection, report.snapshot.id, finding.id);
    await copyAndTell(brief, t("ui.finding_detail.brief_copied"));
  };
  const canOpenFix = useCanOpenFixInEditor(finding.fix?.sql, report.snapshot.server.engine);
  const openInEditor = () => {
    const sql = finding.fix?.sql;
    if (!sql || !canOpenFix) return;
    openEditor({ kind: "draft", sql });
  };

  useHotkeys({
    c: copyFix,
    a: copyBrief,
    ...(canOpenFix ? { e: openInEditor } : {}),
    d: () => toggle(finding.id),
  });

  return (
    <div className="detail">
      <div className="detail-inner">
        <FindingBadges finding={finding} />
        {finding.inactive && (
          <div className="notice finding-detail-stopped">
            <History size={15} />
            <div>
              <StoppedRunning report={report} lastSeen={finding.last_seen} /> {t("ui.finding_detail.check_current")}
            </div>
          </div>
        )}
        <h2 className="selectable">{finding.title}</h2>
        <Summary text={finding.summary} />

        {finding.metrics.length > 0 && <FindingMetrics metrics={finding.metrics} />}

        <SignalEvidence report={report} finding={finding} />

        {finding.facts?.statement_grant && <CachedGrantStatement snapshot={report.snapshot} reference={finding.facts.statement_grant} />}

        {queries.length > 0 && (
          <section>
            <h3>
              {t("ui.finding_detail.affected_queries")} <span className="muted">{count(queries.length)}</span>
            </h3>
            {queries.map(({ ref, query }) => (
              <QueryCard key={query.id} report={report} query={query} node={ref.plan_node} />
            ))}
            {firstWithPlan?.query.plan && (
              <>
                <HotNode
                  plan={firstWithPlan.query.plan}
                  query={firstWithPlan.query}
                  focus={firstWithPlan.ref.plan_node}
                  aboutThePlan={aboutThePlan(finding)}
                  weighed={can(firstWithPlan.query.plan.engine, "plan_estimates") || firstWithPlan.query.plan.kind === "actual"}
                />
                <button type="button" className="btn ghost finding-detail-plan-toggle" onClick={() => setShowPlan((v) => !v)}>
                  {showPlan ? t("ui.finding_detail.hide_plan") : t("ui.finding_detail.show_plan")}
                </button>
                {showPlan && (
                  <div className="finding-detail-plan">
                    <PlanView plan={firstWithPlan.query.plan} query={firstWithPlan.query} focus={firstWithPlan.ref.plan_node} compact />
                  </div>
                )}
              </>
            )}
          </section>
        )}

        {finding.fix && (
          <section>
            <h3>
              {t("ui.finding_detail.fix")}
              {finding.fix.sql && (
                <span className="actions">
                  <button type="button" className="btn" onClick={copyFix}>
                    <Copy size={13} /> {t("ui.common.copy")} <span className="kbd">C</span>
                  </button>
                </span>
              )}
            </h3>
            <p className="fix-summary selectable">
              <Prose text={finding.fix.summary} />
            </p>
            {finding.fix.sql && (
              <div className="codeblock fix-sql">
                <Sql text={finding.fix.sql} pretty={false} />
              </div>
            )}
            {finding.fix.cost && <div className="fix-cost">{t("ui.finding_detail.cost", { cost: finding.fix.cost })}</div>}
          </section>
        )}

        {finding.verify.length > 0 && (
          <section>
            <h3>{t("ui.finding_detail.verify")}</h3>
            <ol className="steps selectable">
              {finding.verify.map((v) => (
                <li key={v}>
                  <Prose text={v} />
                </li>
              ))}
            </ol>
          </section>
        )}

        {finding.caveats.length > 0 && (
          <section>
            <h3>{t("ui.finding_detail.caveats")}</h3>
            <ul className="caveats selectable">
              {finding.caveats.map((c) => (
                <li key={c}>
                  <Prose text={c} />
                </li>
              ))}
            </ul>
          </section>
        )}

        <div className="actionbar">
          <VerifyResult result={verify.result} report={report} onClose={verify.clear} />
          <button type="button" className="btn primary" onClick={copyBrief}>
            <Bot size={14} /> {t("ui.finding_detail.copy_for_agent")} <span className="kbd">A</span>
          </button>
          {canOpenFix && (
            <button type="button" className="btn" onClick={openInEditor}>
              <SquarePen size={13} /> {t("ui.common.open_in_editor")} <span className="kbd">E</span>
            </button>
          )}
          <VerifyButton running={verify.result?.status === "running"} onRun={verify.run} />
          <FindingShareMenu report={report} finding={finding} />
          <span className="spacer" />
          <button type="button" className="btn ghost dismiss" onClick={() => toggle(finding.id)} aria-label={dismissed ? t("ui.finding_detail.restore") : t("ui.common.dismiss")} title={dismissed ? t("ui.finding_detail.restore_title", { key: "D" }) : t("ui.finding_detail.dismiss_title", { key: "D" })}>
            <EyeOff size={13} /> <span className="btn-label">{dismissed ? t("ui.finding_detail.restore") : t("ui.common.dismiss")}</span> <span className="kbd">D</span>
          </button>
        </div>
      </div>
    </div>
  );
}

/** One tag for how much it matters (or, for information and history, what it is); the rest quietly beside it. */
function FindingBadges({ finding }: { finding: Finding }) {
  const actionable = isActionable(finding);
  return (
    <div className="finding-detail-badges">
      <span className={`tag ${actionable ? finding.severity : ""}`}>{actionable ? severityLabel(finding.severity) : actionLabel(finding)}</span>
      <span className="finding-detail-qualifiers">
        {actionable && <span>{actionLabel(finding)}</span>}
        <span>{confidenceLabel(finding.confidence)}</span>
      </span>
    </div>
  );
}

/** The first sentence leads; how the numbers were read and what they rest on is one fold away, never cut. */
function Summary({ text }: { text: string }) {
  const language = useLanguage();
  const { lead, rest } = useMemo(() => splitLead(text, language), [text, language]);
  return (
    <div className="finding-detail-summary selectable">
      <p className="summary">
        <Prose text={lead} />
      </p>
      {rest && (
        <details className="finding-detail-more">
          <summary>{t("ui.finding_detail.more_detail")}</summary>
          <p>
            <Prose text={rest} />
          </p>
        </details>
      )}
    </div>
  );
}

/** The first six metrics; the others one click away rather than silently left out. */
const SHOWN_METRICS = 6;

function FindingMetrics({ metrics }: { metrics: Metric[] }) {
  const [all, setAll] = useState(false);
  const hidden = metrics.length - SHOWN_METRICS;
  return (
    <section>
      <div className="metrics finding-metrics">
        {(all ? metrics : metrics.slice(0, SHOWN_METRICS)).map((m) => (
          <div className={`metric ${m.unit === "text" ? "metric-text" : ""}`} key={m.label}>
            {m.unit === "text" && <div className="label">{m.label}</div>}
            <div className={`value ${m.unit === "text" ? "selectable" : ""}`}>{findingMetric(m)}</div>
            {m.unit !== "text" && <div className="label">{m.label}</div>}
          </div>
        ))}
      </div>
      {hidden > 0 && (
        <button type="button" className="btn ghost small finding-detail-metrics-toggle" aria-expanded={all} onClick={() => setAll((v) => !v)}>
          {all ? t("ui.finding_detail.show_less") : t("ui.finding_detail.more_metrics", { count: count(hidden) })}
        </button>
      )}
    </section>
  );
}

/** The statement in at most five lines; a longer one fades out over its last line and offers the rest in place. */
function SqlPreview({ text }: { text: string }) {
  const box = useRef<HTMLDivElement>(null);
  const [clipped, setClipped] = useState(false);
  const [open, setOpen] = useState(false);
  // Highlighting and fonts settle after the first layout, so the check runs whenever the statement's size changes.
  useLayoutEffect(() => {
    const el = box.current;
    if (!el || open) return;
    const check = () => setClipped(el.scrollHeight > el.clientHeight + 1);
    check();
    const observer = new ResizeObserver(check);
    if (el.firstElementChild) observer.observe(el.firstElementChild);
    return () => observer.disconnect();
  }, [text, open]);
  return (
    <>
      <div ref={box} className={`sql ${open ? "open" : clipped ? "clipped" : ""}`}>
        <Sql text={text} />
      </div>
      {(clipped || open) && (
        <button type="button"
          className="sql-more"
          aria-expanded={open}
          onClick={(e) => {
            e.stopPropagation();
            setOpen((o) => !o);
          }}
          onKeyDown={(e) => e.stopPropagation()}
        >
          {open ? t("ui.finding_detail.show_less") : t("ui.finding_detail.show_all")}
        </button>
      )}
    </>
  );
}

function QueryCard({ report, query, node }: { report: Report; query: QueryStat; node: number | null }) {
  const w = report.snapshot.workload;
  // Share, runs and average as the report states them: over Culprit's scans where they measured it.
  const stated = w ? figures(report, query) : null;
  const share = w && w.total_time_ms > 0 ? stated!.share : null;
  const ran = stated?.said ?? null;
  return (
    <div
      className="qcard"
      role="button"
      tabIndex={0}
      onClick={() => openQuery(query.id)}
      onKeyDown={(e) => e.key === "Enter" && openQuery(query.id)}
    >
      <SqlPreview text={query.text} />
      <div className="qmeta" title={stated?.over ? (stated.totals ? t("ui.finding_detail.over_totals", { over: stated.over, totals: stated.totals }) : t("ui.common.over", { over: stated.over })) : undefined}>
        {share != null && (
          <span>{withElements(t("ui.finding_detail.db_time_share", { share: slot(0) }), [<b key="share">{percent(share)}</b>])}</span>
        )}
        <span>
          {ran != null
            ? ran
            : <><b>{count(stated ? stated.runs : query.executions)}</b>{" "}{stated?.perDay
              ? t("ui.finding_detail.runs_per_day", { n: stated ? stated.runs : query.executions })
              : t("ui.finding_detail.runs", { n: stated ? stated.runs : query.executions })}</>}
        </span>
        <span>{withElements(t("ui.finding_detail.average", { duration: slot(0) }), [<b key="avg">{duration(stated?.mean ?? query.mean_time_ms)}</b>])}</span>
        {stated?.over && <span className="muted">{t("ui.finding_detail.over_short", { over: stated.over })}</span>}
        {query.object_name && <span className="mono">{query.object_name}</span>}
        <span className="open muted">
          {node != null ? t("ui.common.open_plan") : t("ui.finding_detail.open_query")} <ArrowUpRight size={12} />
        </span>
      </div>
    </div>
  );
}

/** When an inactive finding's statements last ran, the way the findings list says it (Overview's `lastRan`). Unchanged
 * since Culprit's first scan of a source that keeps no last run, that scan is only the latest they can have run: they may
 * have stopped long before it, and the deploy that changed them may be an earlier one (culprit_checks'
 * `last_ran_by_first_scan`). */
function StoppedRunning({ report, lastSeen }: { report: Report; lastSeen: string | null }) {
  const workload = report.snapshot.workload;
  const firstScan = workload && !workload.windowed ? (workload.timeline?.starts[0] ?? null) : null;
  const first = firstScan != null ? Date.parse(firstScan) : NaN;
  if (lastSeen != null && Math.abs(first - Date.parse(lastSeen)) < 1000) {
    return (
      <>
        <b>{t("ui.finding_detail.not_run_since_first_scan", { ago: ago(firstScan) })}</b> {t("ui.finding_detail.not_run_since_first_scan_detail")}
      </>
    );
  }
  return (
    <>
      <b>{lastSeen ? t("ui.finding_detail.last_ran", { ago: ago(lastSeen) }) : t("ui.finding_detail.stopped")}</b> {t("ui.finding_detail.stopped_detail")}
    </>
  );
}

function find(node: PlanNode, id: number): PlanNode | null {
  if (node.id === id) return node;
  for (const c of node.children) {
    const hit = find(c, id);
    if (hit) return hit;
  }
  return null;
}

/** The step to look at, as the brief picks it (culprit_checks::finding_step): the one the finding names, else, for a
 *  finding about where its plan does its work, the costliest step (never an exchange) in a plan that does real work and
 *  can state its share. A finding about something else (a result's size, how often a statement runs) points at no
 *  step. A plan without costs or row estimates (SQLite's) names only the step the finding points at, with what it
 *  searches by, and claims no share or estimate. */
function HotNode({ plan, query, focus, weighed, aboutThePlan }: { plan: Plan; query: QueryStat; focus: number | null; weighed: boolean; aboutThePlan: boolean }) {
  const { findingNoShareReason } = usePlanViewer();
  const named = focus != null ? find(plan.root, focus) : null;
  if (!weighed) {
    if (!named) return null;
    const by = named.seek_predicate ?? named.predicate;
    return (
      <div className="hotnode">
        <Flame size={16} />
        <div className="selectable">
          <div>
            <span className="op">{named.op}</span>
            {named.object && <span className="mono"> {named.object}</span>}
            {named.index && <span className="muted"> · {named.index}</span>}
          </div>
          {by && <div className="muted hotnode-line">{t("ui.finding_detail.by", { predicate: shortPredicate(by) })}</div>}
        </div>
      </div>
    );
  }
  const hot = aboutThePlan && doesRealWork(plan) ? hottestStep(plan) : null;
  const node = named ?? (hot && stepShare(plan, hot) != null ? hot : null);
  if (!node) return null;
  // A share only where the plan can state one, in a plan that does real work; otherwise why not.
  const share = stepShare(plan, node);
  const why = share == null ? findingNoShareReason(plan, node, query) : null;
  const read = rowsRead(plan, node);
  // Counted only by an actual plan whose engine reported it; otherwise the optimizer's estimate or the table's size.
  const counted = plan.kind === "actual" && node.rows_read != null;
  const projectedRows = rowsOut(plan, node);
  const returned = node.act_rows != null ? count(node.act_rows) : projectedRows == null ? t("ui.finding_detail.unrecorded_rows") : `~${count(Math.max(1, Math.round(projectedRows)))}`;
  return (
    <div className="hotnode">
      <Flame size={16} />
      <div className="selectable">
        <div>
          <span className="op">{node.op}</span>
          {node.object && <span className="mono"> {node.object}</span>}
          {share != null && <span className="muted"> · {t("ui.finding_detail.plan_cost_share", { share: percent(share) })}</span>}
        </div>
        <div className="muted hotnode-line">
          {read != null
            ? counted
              ? t("ui.finding_detail.reads", { rows: rowCount(read), returned })
              : t("ui.finding_detail.expected_reads", { rows: rowCount(read), returned })
            : node.act_rows != null
              ? t("ui.finding_detail.returns", { rows: rowCount(node.act_rows) })
              : t("ui.finding_detail.estimates", { rows: rowCount(estRows(plan, node)) })}
          {node.predicate ? ` · ${t("ui.finding_detail.filter", { predicate: shortPredicate(node.predicate) })}` : ""}
        </div>
        {why && (
          <div className="muted hotnode-line">
            {why}
          </div>
        )}
      </div>
    </div>
  );
}
