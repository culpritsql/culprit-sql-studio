import {
  ChartColumn,
  ChevronDown,
  CircleCheck,
  Copy,
  Cpu,
  Crosshair,
  KeyRound,
  ListChecks,
  MemoryStick,
  Server,
  SquareCode,
  type LucideIcon,
} from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { key } from "./messages.js";
import { useViewer, type Viewer } from "./host.js";
import { bySeverity, canPlanEstimates, statedInsightShare } from "./plan.js";
import { Prose } from "./Prose.js";
import { Sql } from "./Sql.js";
import type { InsightArea, Severity } from "./types.js";
import type { ViewerInsight, ViewerPlan } from "./viewer-plan.js";

const AREA: Record<InsightArea, { icon: LucideIcon; label: string }> = {
  index: { icon: KeyRound, label: key("ui.plan_insights.area.index") },
  query: { icon: SquareCode, label: key("ui.plan_insights.area.query") },
  statistics: { icon: ChartColumn, label: key("ui.plan_insights.area.statistics") },
  memory: { icon: MemoryStick, label: key("ui.plan_insights.area.memory") },
  parallelism: { icon: Cpu, label: key("ui.plan_insights.area.parallelism") },
  server: { icon: Server, label: key("ui.plan_insights.area.server") },
};

const SEVERITY_LABEL: Record<Severity, string> = {
  high: key("ui.plan_insights.severity.high"),
  medium: key("ui.plan_insights.severity.medium"),
  low: key("ui.plan_insights.severity.low"),
};

const SEVERITY_COUNT: Record<Severity, string> = {
  high: key("ui.plan_insights.count.high"),
  medium: key("ui.plan_insights.count.medium"),
  low: key("ui.plan_insights.count.low"),
};

const shareOf = (plan: ViewerPlan, i: ViewerInsight): number | null =>
  canPlanEstimates(plan.engine) || plan.kind === "actual" ? statedInsightShare(plan, i) : null;
const SHOWN = 4;

type MarkdownFormat = Pick<Viewer, "t" | "percent">;

const insightMarkdown = ({ t, percent }: MarkdownFormat, i: ViewerInsight, share: number | null) => {
  const severity = t(SEVERITY_LABEL[i.severity]);
  const area = t(AREA[i.area].label);
  return [
    share != null
      ? t("ui.plan_insights.md.heading_share", { severity, area, title: i.title, share: percent(share) })
      : t("ui.plan_insights.md.heading", { severity, area, title: i.title }),
    "",
    i.detail,
    "",
    t("ui.plan_insights.md.fix", { fix: i.fix }),
    ...(i.fix_sql ? ["", "```sql", i.fix_sql, "```"] : []),
    "",
    t("ui.plan_insights.md.verify", { verify: i.verify }),
  ].join("\n");
};

const insightsMarkdown = (viewer: MarkdownFormat, plan: ViewerPlan, items: ViewerInsight[]) => {
  const { t } = viewer;
  return [
    t("ui.plan_insights.md.title"),
    ...(plan.statement ? [t("ui.plan_insights.md.statement"), ["```sql", plan.statement.trim(), "```"].join("\n")] : []),
    ...items.map((i, n) => `### ${n + 1}. ${insightMarkdown(viewer, i, shareOf(plan, i))}`),
  ].join("\n\n");
};

function InsightCounts({ counts }: { counts: Record<Severity, number> }) {
  const { t } = useViewer();
  return (
    <span className="ins-counts">
      {(["high", "medium", "low"] as Severity[])
        .filter((s) => counts[s] > 0)
        .map((s) => (
          <span key={s} className={`ins-count ${s}`}>
            <i />
            {t(SEVERITY_COUNT[s], { n: counts[s], count: String(counts[s]) })}
          </span>
        ))}
    </span>
  );
}

/** One finding: a row naming it and its share of the plan, opening into what it means, the fix and how to verify it. */
function InsightItem({ plan, insight: i, expanded, related, onToggle, onSelectNode, onStep }: {
  plan: ViewerPlan;
  insight: ViewerInsight;
  expanded: boolean;
  related: boolean;
  onToggle: () => void;
  onSelectNode: (id: number) => void;
  /** Move focus to the previous (-1) or next (1) row. */
  onStep: (by: -1 | 1) => void;
}) {
  const viewer = useViewer();
  const { copyAndTell, percent, t } = viewer;
  const area = AREA[i.area];
  const Icon = area.icon;
  const share = shareOf(plan, i);
  return (
    <div role="listitem" className={`ins ${i.severity} ${expanded ? "open" : ""} ${related ? "related" : ""}`}>
      <button
        type="button"
        className="ins-row"
        aria-current={related || undefined}
        aria-expanded={expanded}
        onClick={() => {
          onToggle();
          if (i.nodes[0] != null) onSelectNode(i.nodes[0]);
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowDown" || e.key === "ArrowUp") {
            e.preventDefault();
            onStep(e.key === "ArrowDown" ? 1 : -1);
          } else if (e.key === "Escape" && expanded) {
            e.preventDefault();
            onToggle();
          }
        }}
      >
        <span className="ins-sev" title={t("ui.plan_insights.severity_title", { severity: i.severity })} />
        <span className="ins-area" title={t(area.label)}>
          <Icon size={13} />
        </span>
        <span className="ins-title">{i.title}</span>
        {share != null && (
          <span className="ins-impact" title={t("ui.plan_insights.share_title")}>
            <span className="ins-bar">
              <span style={{ width: `${Math.max(4, Math.min(100, share * 100))}%` }} />
            </span>
            {percent(share)}
          </span>
        )}
        <ChevronDown size={14} className="ins-chev" />
      </button>
      {expanded && (
        <div className="ins-body">
          <p className="ins-detail">
            <Prose text={i.detail} />
          </p>
          <div className="ins-block">
            <div className="ins-block-label">{t("ui.plan_insights.fix")}</div>
            <p>
              <Prose text={i.fix} />
            </p>
            {i.fix_sql && (
              <div className="ins-sql">
                <Sql text={i.fix_sql} />
                <button
                  type="button"
                  className="btn ghost small ins-copy"
                  onClick={() => copyAndTell(i.fix_sql!, t("ui.plan_insights.fix_copied"))}
                  title={t("ui.plan_insights.copy_fix_title")}
                >
                  <Copy size={12} /> {t("ui.common.copy")}
                </button>
              </div>
            )}
          </div>
          <div className="ins-block">
            <div className="ins-block-label">{t("ui.plan_insights.verify")}</div>
            <p>{i.verify}</p>
          </div>
          <div className="ins-actions">
            {i.nodes[0] != null && (
              <button type="button" className="btn ghost small" onClick={() => onSelectNode(i.nodes[0]!)}>
                <Crosshair size={12} /> {t("ui.plan_insights.show_operator")}
              </button>
            )}
            <button
              type="button"
              className="btn ghost small"
              onClick={() => copyAndTell(insightMarkdown(viewer, i, share), t("ui.plan_insights.copied_one"))}
              title={t("ui.plan_insights.copy_one_title")}
            >
              <Copy size={12} /> {t("ui.plan_insights.copy_one")}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

/**
 * What the plan's rules found, most important first: one line (the counts and the top finding) that opens into the
 * list with each fix. The assessment's caveats belong to the plan's header line, not here.
 */
export function PlanInsights({ plan, selectedNode, onSelectNode }: { plan: ViewerPlan; selectedNode?: number | null; onSelectNode: (id: number) => void }) {
  const viewer = useViewer();
  const { copyAndTell, t } = viewer;
  const items = useMemo(() => [...(plan.insights?.items ?? [])].sort(bySeverity), [plan]);
  const [open, setOpen] = useState<number | null>(null);
  const [all, setAll] = useState(false);
  const [listOpen, setListOpen] = useState(false);
  const list = useRef<HTMLDivElement>(null);
  const counts = useMemo(() => {
    const c: Record<Severity, number> = { high: 0, medium: 0, low: 0 };
    items.forEach((i) => (c[i.severity] += 1));
    return c;
  }, [items]);

  useEffect(() => {
    if (selectedNode == null) return;
    const index = items.findIndex((i) => i.nodes.includes(selectedNode));
    if (index >= SHOWN) setAll(true);
  }, [selectedNode, items]);

  if (!plan.insights) return null;

  if (items.length === 0) {
    return (
      <div className="culprit-pv insights ins-strip empty-insights">
        <CircleCheck size={14} className="ok" />
        <span className="ins-empty-title">{t("ui.plan_insights.none")}</span>
      </div>
    );
  }

  const shown = all ? items : items.slice(0, SHOWN);
  const focusRow = (index: number) => list.current?.querySelectorAll<HTMLButtonElement>(".ins-row")[index]?.focus();

  return (
    <section className={`culprit-pv insights ins-strip ${listOpen ? "open" : ""}`} aria-label={t("ui.plan_insights.label")}>
      <header className="ins-head">
        <button type="button" className="ins-toggle" aria-expanded={listOpen} onClick={() => setListOpen((v) => !v)}>
          <ListChecks size={14} />
          <span className="ins-label">{t("ui.plan_insights.title")}</span>
          <InsightCounts counts={counts} />
          {!listOpen && <span className="ins-top">{items[0]!.title}</span>}
          <ChevronDown size={14} className="ins-chev" />
        </button>
        {listOpen && (
          <button
            type="button"
            className="btn ghost small ins-copy-all"
            onClick={() => copyAndTell(insightsMarkdown(viewer, plan, items), t("ui.plan_insights.copied_all", { count: items.length }))}
            title={t("ui.plan_insights.copy_all_title")}
          >
            <Copy size={12} /> {t("ui.common.copy")}
          </button>
        )}
      </header>
      {listOpen && (
        <>
          <div className="ins-list" ref={list} role="list" aria-label={t("ui.plan_insights.list_label")}>
            {shown.map((i, index) => (
              <InsightItem
                key={`${i.rule}-${i.nodes[0] ?? index}`}
                plan={plan}
                insight={i}
                expanded={open === index}
                related={selectedNode != null && i.nodes.includes(selectedNode)}
                onToggle={() => setOpen(open === index ? null : index)}
                onSelectNode={onSelectNode}
                onStep={(by) => focusRow(Math.min(shown.length - 1, Math.max(0, index + by)))}
              />
            ))}
          </div>
          {items.length > SHOWN && (
            <button type="button" className="ins-more" onClick={() => setAll((v) => !v)}>
              {all ? t("ui.plan_insights.show_fewer") : t("ui.plan_insights.show_more", { count: String(items.length - SHOWN) })}
            </button>
          )}
        </>
      )}
    </section>
  );
}
