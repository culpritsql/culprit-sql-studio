import { ChevronDown, ChevronRight, Flame, TriangleAlert } from "lucide-react";
import { useEffect, useMemo, useState, type CSSProperties } from "react";
import { key } from "./messages.js";
import { heat, operatorTree } from "./operator-tree.js";
import { PlanSearch, useExpandedPaths, usePlanSearch } from "./PlanSearch.js";
import { ActualSummary } from "./ActualSummary.js";
import { useViewer } from "./host.js";
import {
  canPlanEstimates,
  estRows,
  estRowsForRuns,
  insightsByNode,
  misestimate,
  type PlanQueryIdentity,
} from "./plan.js";
import { NodeDetails } from "./NodeDetails.js";
import { OpIcon } from "./OpIcon.js";
import type { PlanViewerTheme } from "./PlanViewer.js";
import type { ViewerInsight, ViewerNode, ViewerPlan } from "./viewer-plan.js";

type Props = {
  plan: ViewerPlan;
  query?: PlanQueryIdentity | null;
  focus?: number | null;
  compact?: boolean;
  selectedId?: number | null;
  onSelect?: (id: number) => void;
  /** `full`: kind, operator count, cost, warnings and search; `search`: search alone, where the host's header line
   * already says the rest; `none`: no header. */
  header?: "full" | "search" | "none";
  /** The published spelling of `header`: `false` is `header="none"`. */
  showHeader?: boolean;
  showActualSummary?: boolean;
  showProps?: boolean;
  showInsights?: boolean;
  theme?: PlanViewerTheme;
  className?: string;
};

const WARNING_LABEL: Record<string, string> = {
  "implicit-conversion": key("ui.plan_view.warning.implicit_conversion"),
  spill: key("ui.plan_view.warning.spill"),
  "no-join-predicate": key("ui.plan_view.warning.no_join_predicate"),
  "missing-statistics": key("ui.plan_view.warning.missing_statistics"),
  "memory-grant": key("ui.plan_view.warning.memory_grant"),
  misestimate: key("ui.plan_view.warning.misestimate"),
  "residual-predicate": key("ui.plan_view.warning.residual_predicate"),
};

export function PlanView({
  plan,
  query,
  focus,
  compact,
  selectedId,
  onSelect,
  header: headerProp,
  showHeader = true,
  showActualSummary = true,
  showProps = true,
  showInsights = true,
  theme,
  className,
}: Props) {
  const { count, findingNoShareReason, noShareReason, percent, planCost, planKindLabel, planShares, predicateLabel, rows: rowsText, t } = useViewer();
  const header = headerProp ?? (showHeader ? "full" : "none");
  const tree = useMemo(() => operatorTree(plan.root), [plan.root]);
  const { nodes } = tree;
  const flagged = useMemo(() => (showInsights ? insightsByNode(plan) : new Map<number, ViewerInsight[]>()), [plan, showInsights]);
  const warningLabel = (w: string) => Object.hasOwn(WARNING_LABEL, w) ? t(WARNING_LABEL[w]!) : w;
  const shares = useMemo(() => planShares(plan, query), [plan, query, planShares]);
  const reason = (n: ViewerNode) => (focus === n.id ? findingNoShareReason(plan, n, query) : noShareReason(plan, n, query));
  const focused = nodes.find((n) => n.id === focus);
  const note = shares.basis === "cost" && focused && shares.stated.get(focused.id) == null ? reason(focused) ?? shares.note : shares.note;
  const shareOf = (n: ViewerNode) => shares.stated.get(n.id) ?? null;
  const hottest = shares.hottest;
  const target = focus ?? hottest?.id ?? plan.root.id;
  const hotPath = useMemo(() => tree.pathsTo([target]), [tree, target]);

  const search = usePlanSearch(tree);
  const [expanded, setExpanded] = useExpandedPaths(tree, search.matchedIds, () => {
    const open = new Set<number>(hotPath);
    nodes.forEach((n) => {
      if (shares.total <= 0 || (shares.subtree.get(n.id) ?? 0) >= 0.05) open.add(n.id);
    });
    return open;
  });
  const [selected, setSelected] = useState<number | null>(selectedId ?? target);
  const selectedNode = nodes.find((n) => n.id === selected) ?? null;

  useEffect(() => {
    if (selectedId == null) return;
    setSelected(selectedId);
    const path = tree.pathsTo([selectedId]);
    setExpanded((prev) => new Set([...prev, ...path]));
  }, [selectedId, tree]);

  const hasActuals = nodes.some((n) => n.act_rows != null);
  const weighed = canPlanEstimates(plan.engine) || hasActuals;

  const toggle = (id: number) =>
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });

  const select = (id: number) => {
    setSelected(id);
    onSelect?.(id);
  };

  const rows: { node: ViewerNode; depth: number }[] = [];
  const visit = (node: ViewerNode, depth: number) => {
    rows.push({ node, depth });
    if (expanded.has(node.id)) node.children.forEach((c) => visit(c, depth + 1));
  };
  visit(plan.root, 0);

  return (
    <div className={`culprit-pv plan ${className ?? ""}`} data-theme={theme && theme !== "system" ? theme : undefined}>
      {(header === "full" || (header === "search" && !compact)) && (
        <div className="plan-head">
        {header === "full" && <>
        <span className="tag">{planKindLabel(plan)}</span>
        <span>
          {t("ui.common.plan_operators", { count: nodes.length })}
          {weighed &&
            ` · ${
              plan.facts.estimated_cost_unavailable
                ? t("ui.common.plan_cost_unavailable")
                : t("ui.common.plan_cost", { cost: planCost(plan.total_cost || plan.root.subtree_cost) })
            }`}
        </span>
        {plan.warnings.length > 0 && (
          <span className="warn-chip">
            <TriangleAlert size={11} />
            {plan.warnings.map(warningLabel).join(", ")}
          </span>
        )}
        </>}
        <span className="spacer" />
        {!compact && <PlanSearch search={search} selected={selected} onSelect={select} />}
      </div>
      )}
      {showActualSummary && plan.kind === "actual" && <ActualSummary plan={plan} onPick={select} />}
      <div className="plan-cols">
        <span>{t("ui.plan_view.operator")}</span>
        <span>{hasActuals ? t("ui.plan_view.rows_est_actual") : weighed ? t("ui.plan_view.est_rows") : ""}</span>
        <span>{shares.basis === "time" ? t("ui.plan_view.own_time") : weighed ? t("ui.plan_view.self_cost") : ""}</span>
      </div>
      <div style={compact ? { maxHeight: 340, overflowY: "auto" } : undefined}>
        {rows.map(({ node, depth }) => {
          const share = shareOf(node);
          const mis = node.warnings.includes("misestimate") ? misestimate(plan, node) : null;
          return (
            <button
              type="button"
              key={node.id}
              className={`pnode ${selected === node.id ? "sel" : ""} ${hotPath.has(node.id) ? "hot" : ""} ${search.matchedSet.has(node.id) ? "match" : ""}`}
              onClick={() => select(node.id)}
              onDoubleClick={() => toggle(node.id)}
              aria-expanded={node.children.length > 0 ? expanded.has(node.id) : undefined}
              onKeyDown={(e) => {
                const open = expanded.has(node.id);
                if (node.children.length > 0 && ((e.key === "ArrowRight" && !open) || (e.key === "ArrowLeft" && open))) {
                  e.preventDefault();
                  toggle(node.id);
                }
              }}
            >
              <span className="label">
                <span className="indent" style={{ "--depth": Math.min(depth, 12) } as CSSProperties} />
                <span
                  className="twisty"
                  aria-hidden
                  onClick={(e) => {
                    e.stopPropagation();
                    toggle(node.id);
                  }}
                >
                  {node.children.length > 0 ? expanded.has(node.id) ? <ChevronDown size={14} /> : <ChevronRight size={14} /> : null}
                </span>
                <span className="lines">
                  <span className="line1">
                    <span className="op-icon">
                      <OpIcon node={node} size={13} />
                    </span>
                    {node.id === hottest?.id && (share ?? 0) >= 0.05 && <Flame size={13} color="var(--heat-4)" className="flame" />}
                    <span className="opname" title={node.op}>
                      {node.op}
                    </span>
                    {flagged.get(node.id)?.[0] && (
                      <span className={`tree-flag ${flagged.get(node.id)![0]!.severity}`} title={flagged.get(node.id)!.map((i) => i.title).join("\n")}>
                        {flagged.get(node.id)!.length}
                      </span>
                    )}
                    {node.object && (
                      <span className="obj" title={node.index ? `${node.object} · ${node.index}` : node.object}>
                        {node.object}
                        {node.index ? ` · ${node.index}` : ""}
                      </span>
                    )}
                  </span>
                  {(node.warnings.length > 0 || node.predicate || node.seek_predicate) && (
                    <span className="line2">
                      {node.warnings.map((w) => (
                        <span key={w} className="warn-chip">
                          {warningLabel(w)}
                        </span>
                      ))}
                      {(node.seek_predicate || node.predicate) && (
                        <span className="pred">{node.seek_predicate ? predicateLabel("seek", node.seek_predicate) : predicateLabel("filter", node.predicate ?? "")}</span>
                      )}
                    </span>
                  )}
                </span>
              </span>
              <span className="rows">
                {node.act_rows != null ? (
                  <>
                    <span className="rows-pair">
                      {rowsText(estRowsForRuns(plan, node))} <span className="arrow">→</span> {rowsText(node.act_rows)}
                    </span>
                    {mis != null && (
                      <span className="mis">
                        {mis < 0 ? t("ui.plan_view.over", { times: count(Math.abs(mis)) }) : t("ui.plan_view.under", { times: count(Math.abs(mis)) })}
                      </span>
                    )}
                  </>
                ) : (
                  weighed && rowsText(estRows(plan, node))
                )}
              </span>
              <span className="cost">
                {weighed &&
                  (share != null ? (
                    <>
                      <span className="num">{percent(share)}</span>
                      <span className="heat">
                        <span style={{ width: `${Math.max(2, Math.min(100, share * 100))}%`, background: heat(share, "var(--heat-0)") }} />
                      </span>
                    </>
                  ) : (
                    <span className="num muted" title={reason(node) ?? undefined}>
                      -
                    </span>
                  ))}
              </span>
            </button>
          );
        })}
      </div>
      {weighed && note && <div className="muted" style={{ fontSize: 12, padding: "6px 10px" }}>{note}</div>}
      {selectedNode && showProps && (
        <NodeDetails
          plan={plan}
          estimates={weighed}
          actual={plan.kind === "actual"}
          node={selectedNode}
          share={shareOf(selectedNode)}
          subtreeShare={shares.statedSubtree.get(selectedNode.id) ?? null}
          noShare={shares.basis === "cost" ? reason(selectedNode) : null}
          insights={flagged.get(selectedNode.id)}
        />
      )}
    </div>
  );
}

/** Alias of PlanView for ergonomic granular imports alongside PlanCanvas. */
export const PlanTree = PlanView;

/** Pass the owning plan to include the operator’s native facts and portable view. */
export function NodeProps({ plan, node, share, insights }: { plan?: ViewerPlan; node: ViewerNode; share: number | null; insights?: ViewerInsight[] }) {
  return <NodeDetails plan={plan} node={node} share={share} insights={insights} />;
}
