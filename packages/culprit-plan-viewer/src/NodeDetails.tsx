import { TriangleAlert } from "lucide-react";
import { PageServerIoDetails, PlanStorage } from "./engines/panels.js";
import { useViewer, type Viewer } from "./host.js";
import type { Translate } from "./messages.js";
import { estRowsForRuns, misestimate, operatorRuns, operatorView, shortPredicate } from "./plan.js";
import { NodeProperties } from "./NodeProperties.js";
import { NodeIoDetails, NodeParallelism } from "./NodeRuntimeDetails.js";
import { OpIcon } from "./OpIcon.js";
import type { PlanViewerTheme } from "./PlanViewer.js";
import type { ViewerInsight, ViewerNode, ViewerPlan } from "./viewer-plan.js";

function warningLabel(t: Translate, warning: string): string {
  switch (warning) {
    case "implicit-conversion":
      return t("ui.node_details.warning.implicit_conversion");
    case "spill":
      return t("ui.node_details.warning.spill");
    case "no-join-predicate":
      return t("ui.node_details.warning.no_join_predicate");
    case "missing-statistics":
      return t("ui.node_details.warning.missing_statistics");
    case "memory-grant":
      return t("ui.node_details.warning.memory_grant");
    case "misestimate":
      return t("ui.node_details.warning.misestimate");
    case "residual-predicate":
      return t("ui.node_details.warning.residual_predicate");
    default:
      return warning;
  }
}

function ratio({ exact, t }: Pick<Viewer, "exact" | "t">, plan: ViewerPlan | undefined, n: ViewerNode) {
  const factor = misestimate(plan, n);
  if (factor == null || Math.abs(factor) < 2) return null;
  return (
    <span className={`nd-ratio ${n.warnings.includes("misestimate") ? "bad" : ""}`}>
      {factor > 0
        ? t("ui.node_details.more_than_expected", { factor: exact(Math.round(Math.abs(factor))) })
        : t("ui.node_details.fewer_than_expected", { factor: exact(Math.round(Math.abs(factor))) })}
    </span>
  );
}

/** One operator, explained: what it does, its rows, cost, buffers/I/O, parallelism, warnings, then raw properties on demand. */
export function NodeDetails({
  plan,
  node,
  share,
  subtreeShare,
  noShare,
  insights = [],
  estimates = true,
  actual = false,
  theme,
  className,
}: {
  plan?: ViewerPlan;
  node: ViewerNode;
  share: number | null;
  subtreeShare?: number | null;
  noShare?: string | null;
  insights?: ViewerInsight[];
  estimates?: boolean;
  actual?: boolean;
  theme?: PlanViewerTheme;
  className?: string;
}) {
  const viewer = useViewer();
  const { cost, duration, exact, percent, t } = viewer;
  const split = node.facts.estimated_cpu_share;
  const removed = node.facts.rows_removed_by_filter;
  const executions = operatorRuns(plan, node) ?? 0;

  return (
    <div className={`culprit-pv nd ${className ?? ""}`} data-theme={theme && theme !== "system" ? theme : undefined}>
      <div className="nd-head">
        <span className="nd-icon">
          <OpIcon node={node} size={16} />
        </span>
        <div className="nd-title">
          <div className="nd-op">
            {node.op}
            {node.detail && <span className="nd-detail">{node.detail}</span>}
          </div>
          {(node.object || node.index) && (
            <div className="nd-obj mono">
              {node.object}
              {node.index && <span className="muted"> · {node.index}</span>}
            </div>
          )}
        </div>
        {estimates &&
          (share != null ? (
            <span className="nd-share" title={t("ui.node_details.share_hint")}>
              {percent(share)}
              <span className="muted"> {t("ui.node_details.of_the_work")}</span>
            </span>
          ) : (
            <span className="nd-share muted" title={noShare ?? undefined}>
              {t("ui.node_details.no_share_of_work")}
            </span>
          ))}
      </div>

      {insights.length > 0 && (
        <ul className="nd-insights">
          {insights.map((i) => (
            <li key={i.rule} className={i.severity}>
              <i />
              {i.title}
            </li>
          ))}
        </ul>
      )}

      <PlanStorage plan={plan} nodeId={node.id} />
      <div className="nd-grid">
        {(node.seek_predicate || node.predicate) && (
          <section className="nd-card wide">
            <h4>{t("ui.node_details.what_it_does")}</h4>
            {node.seek_predicate && (
              <div className="nd-cond">
                <span className="nd-k">{node.kind === "seek" || node.kind === "lookup" ? t("ui.node_details.seeks_on") : t("ui.node_details.index_condition")}</span>
                <code>{shortPredicate(node.seek_predicate)}</code>
              </div>
            )}
            {node.predicate && (
              <div className="nd-cond">
                <span className="nd-k">{t("ui.node_details.then_filters")}</span>
                <code>{shortPredicate(node.predicate)}</code>
              </div>
            )}
          </section>
        )}
        {estimates && (
          <section className="nd-card">
            <h4>{t("ui.node_details.rows")}</h4>
            <dl>
              <dt>{t("ui.node_details.estimated")}</dt>
              <dd title={node.act_executions != null ? t("ui.node_details.estimated_hint") : undefined}>{exact(estRowsForRuns(plan, node))}</dd>
              {node.act_rows != null && (
                <>
                  <dt>{t("ui.node_details.actual")}</dt>
                  <dd>
                    {exact(node.act_rows)} {ratio(viewer, plan, node)}
                  </dd>
                </>
              )}
              {executions > 1 && (
                <>
                  <dt>{node.act_executions != null ? t("ui.node_details.ran") : t("ui.node_details.expected_runs")}</dt>
                  <dd>{t("ui.node_details.times", { n: executions, count: exact(executions) })}</dd>
                </>
              )}
              {node.rows_read != null && (
                <>
                  <dt>{actual ? t("ui.node_details.read") : t("ui.node_details.expected_to_read")}</dt>
                  <dd>{exact(node.rows_read)}</dd>
                </>
              )}
              {removed != null && (
                <>
                  <dt>{t("ui.node_details.filtered_out")}</dt>
                  <dd>{exact(removed)}</dd>
                </>
              )}
              {node.table_rows != null && (
                <>
                  <dt>{t("ui.node_details.in_table")}</dt>
                  <dd>{exact(node.table_rows)}</dd>
                </>
              )}
            </dl>
          </section>
        )}
        {estimates && (
          <section className="nd-card">
            <h4>{t("ui.node_details.cost")}</h4>
            <dl>
              <dt>{t("ui.node_details.this_operator")}</dt>
              <dd>
                {share != null ? percent(share) : t("ui.node_details.no_share")}{" "}
                <span className="muted">
                  · {plan?.facts.estimated_cost_unavailable ? t("ui.node_details.cost_unavailable") : t("ui.node_details.units", { cost: cost(node.self_cost) })}
                </span>
              </dd>
              {subtreeShare != null && (
                <>
                  <dt>{t("ui.node_details.with_inputs")}</dt>
                  <dd>{percent(subtreeShare)}</dd>
                </>
              )}
              {node.act_time_ms != null && (
                <>
                  <dt>{t("ui.node_details.actual_time")}</dt>
                  <dd>{duration(node.act_time_ms)}</dd>
                </>
              )}
            </dl>
            {share == null && noShare && <p className="muted" style={{ margin: "6px 0 0", fontSize: 12 }}>{noShare}</p>}
            {split != null && (
              <div className="nd-split" title={t("ui.node_details.split_hint", { cpu: percent(split), io: percent(1 - split) })}>
                <div className="nd-split-bar">
                  <span className="cpu" style={{ width: `${split * 100}%` }} />
                  <span className="io" style={{ width: `${(1 - split) * 100}%` }} />
                </div>
                <div className="nd-split-legend">
                  <span>
                    <i className="cpu" />
                    {t("ui.node_details.cpu_share", { share: percent(split) })}
                  </span>
                  <span>
                    <i className="io" />
                    {t("ui.node_details.io_share", { share: percent(1 - split) })}
                  </span>
                </div>
              </div>
            )}
          </section>
        )}
        <NodeIoDetails node={node} engine={plan?.engine} />
        <NodeParallelism node={node} />
        {node.warnings.length > 0 && (
          <section className="nd-card nd-warn">
            <h4>
              <TriangleAlert size={12} /> {t("ui.node_details.warnings")}
            </h4>
            <ul>
              {node.warnings.map((w) => (
                <li key={w}>{warningLabel(t, w)}</li>
              ))}
            </ul>
          </section>
        )}
      </div>

      <PageServerIoDetails key={node.id} operator={operatorView(plan, node)} />

      <NodeProperties node={node} />
    </div>
  );
}
