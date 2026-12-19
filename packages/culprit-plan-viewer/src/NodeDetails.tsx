import { ChevronRight, Search, TriangleAlert } from "lucide-react";
import { useMemo, useState } from "react";
import { DEFAULT_ENGINES } from "./defaults.js";
import { PageServerIoDetails, PlanStorage } from "./engines/panels.js";
import * as projectedFields from "./engines/properties.js";
import { useViewer, type Viewer } from "./host.js";
import type { Translate } from "./messages.js";
import { estRowsForRuns, misestimate, operatorRuns, operatorView, shortPredicate } from "./plan.js";
import { OpIcon } from "./OpIcon.js";
import type { PlanViewerTheme } from "./PlanViewer.js";
import type { Engine, Plan, PlanInsight, PlanNode } from "./types.js";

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

const SHOWN = new Set<string>(Object.values(projectedFields).flat());

function pageSizeKb(engine?: Engine): number | null {
  return engine ? DEFAULT_ENGINES[engine]?.page_size_kb ?? null : null;
}

function formatPages({ dataSize, exact }: Pick<Viewer, "dataSize" | "exact">, pages: number, engine?: Engine): string {
  const base = exact(pages);
  const sizeKb = pageSizeKb(engine);
  if (sizeKb == null || pages <= 0) return base;
  return `${base} (${dataSize(pages * sizeKb, "kb")})`;
}

function ratio({ exact, t }: Pick<Viewer, "exact" | "t">, plan: Plan | undefined, n: PlanNode) {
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
  plan?: Plan;
  node: PlanNode;
  share: number | null;
  subtreeShare?: number | null;
  noShare?: string | null;
  insights?: PlanInsight[];
  estimates?: boolean;
  actual?: boolean;
  theme?: PlanViewerTheme;
  className?: string;
}) {
  const viewer = useViewer();
  const { cost, count, dataSize, duration, exact, percent, propValue, t } = viewer;
  const [filter, setFilter] = useState("");
  const props = useMemo(() => {
    const q = filter.trim().toLowerCase();
    return Object.entries(node.props)
      .filter(([k, v]) => v != null && v !== "" && !SHOWN.has(k))
      .filter(([k, v]) => !q || k.toLowerCase().includes(q) || v.toLowerCase().includes(q))
      .sort(([a], [b]) => a.localeCompare(b));
  }, [node, filter]);
  const split = node.facts.estimated_cpu_share;
  const removed = node.facts.rows_removed_by_filter;
  const executions = operatorRuns(plan, node) ?? 0;

  const rt = node.runtime;
  const logicalReads = rt?.logical_reads ?? null;
  const physicalReads = rt?.physical_reads ?? null;
  const cachedReads = logicalReads != null && physicalReads != null ? Math.max(0, logicalReads - physicalReads) : null;
  const hitShare = logicalReads != null && logicalReads > 0 && cachedReads != null ? cachedReads / logicalReads : null;
  const spillPages = rt?.spill_pages != null && rt.spill_pages > 0 ? rt.spill_pages : null;
  const cpuMs = rt?.cpu_ms ?? null;
  const heapFetches = node.facts.heap_fetches != null && node.facts.heap_fetches > 0 ? node.facts.heap_fetches : null;
  const sortSpaceKb = node.facts.sort_space_kb != null && node.facts.sort_space_kb > 0 ? node.facts.sort_space_kb : null;
  const diskUsageKb = node.facts.disk_usage_kb != null && node.facts.disk_usage_kb > 0 ? node.facts.disk_usage_kb : null;
  const ioReadMs = node.facts.io_read_ms;
  const ioWriteMs = node.facts.io_write_ms;
  const walBytes = node.facts.wal_bytes;
  const execMode = node.facts.actual_execution_mode ?? null;

  const hasIoCard =
    logicalReads != null ||
    physicalReads != null ||
    spillPages != null ||
    cpuMs != null ||
    heapFetches != null ||
    sortSpaceKb != null ||
    diskUsageKb != null ||
    ioReadMs != null ||
    ioWriteMs != null ||
    walBytes != null ||
    execMode != null;

  const workersPlanned = node.facts.workers_planned ?? null;
  const workersLaunched = node.facts.workers_launched ?? null;
  const threadRows = rt?.thread_rows ?? [];
  const maxWorkerRows = threadRows.length > 0 ? Math.max(1, ...threadRows) : 1;
  const hasParallelCard = workersPlanned != null || workersLaunched != null || threadRows.length > 1;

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
        {hasIoCard && (
          <section className="nd-card">
            <h4>{t("ui.node_details.io_buffers")}</h4>
            <dl>
              {logicalReads != null && (
                <>
                  <dt>{t("ui.node_details.logical_reads")}</dt>
                  <dd>{formatPages(viewer, logicalReads, plan?.engine)}</dd>
                </>
              )}
              {cachedReads != null && cachedReads > 0 && (
                <>
                  <dt>{t("ui.node_details.from_cache")}</dt>
                  <dd>{formatPages(viewer, cachedReads, plan?.engine)}</dd>
                </>
              )}
              {physicalReads != null && physicalReads > 0 && (
                <>
                  <dt>{t("ui.node_details.from_disk")}</dt>
                  <dd>{formatPages(viewer, physicalReads, plan?.engine)}</dd>
                </>
              )}
              {spillPages != null && (
                <>
                  <dt>{t("ui.node_details.spill_pages")}</dt>
                  <dd>
                    <span className="nd-ratio bad">{formatPages(viewer, spillPages, plan?.engine)}</span>
                  </dd>
                </>
              )}
              {sortSpaceKb != null && (
                <>
                  <dt>{t("ui.node_details.sort_memory")}</dt>
                  <dd>{dataSize(sortSpaceKb, "kb")}</dd>
                </>
              )}
              {diskUsageKb != null && sortSpaceKb == null && (
                <>
                  <dt>{t("ui.node_details.work_memory")}</dt>
                  <dd>{dataSize(diskUsageKb, "kb")}</dd>
                </>
              )}
              {heapFetches != null && (
                <>
                  <dt>{t("ui.node_details.heap_fetches")}</dt>
                  <dd>{exact(heapFetches)}</dd>
                </>
              )}
              {cpuMs != null && (
                <>
                  <dt>{t("ui.node_details.cpu_time")}</dt>
                  <dd>{duration(cpuMs)}</dd>
                </>
              )}
              {ioReadMs != null && (
                <>
                  <dt>{t("ui.node_details.io_read_time")}</dt>
                  <dd>{duration(ioReadMs)}</dd>
                </>
              )}
              {ioWriteMs != null && (
                <>
                  <dt>{t("ui.node_details.io_write_time")}</dt>
                  <dd>{duration(ioWriteMs)}</dd>
                </>
              )}
              {walBytes != null && (
                <>
                  <dt>{t("ui.node_details.wal_bytes")}</dt>
                  <dd>{dataSize(walBytes, "bytes")}</dd>
                </>
              )}
              {execMode != null && (
                <>
                  <dt>{t("ui.node_details.execution_mode")}</dt>
                  <dd>
                    {execMode.kind === "batch"
                      ? t("ui.node_details.mode_batch")
                      : execMode.kind === "row"
                        ? t("ui.node_details.mode_row")
                        : execMode.value}
                  </dd>
                </>
              )}
            </dl>
            {hitShare != null && (
              <div className="nd-split">
                <div className="nd-split-bar">
                  <span className="hit" style={{ width: `${hitShare * 100}%` }} />
                  <span className="disk" style={{ width: `${(1 - hitShare) * 100}%` }} />
                </div>
                <div className="nd-split-legend">
                  <span>
                    <i className="hit" />
                    {t("ui.node_details.cache_hit_share", { share: percent(hitShare) })}
                  </span>
                  <span>
                    <i className="disk" />
                    {t("ui.node_details.disk_read_share", { share: percent(1 - hitShare) })}
                  </span>
                </div>
              </div>
            )}
          </section>
        )}
        {hasParallelCard && (
          <section className="nd-card">
            <h4>{t("ui.node_details.parallelism")}</h4>
            <dl>
              {(workersLaunched != null || workersPlanned != null) && (
                <>
                  <dt>{t("ui.node_details.workers_launched")}</dt>
                  <dd>
                    {workersLaunched != null && workersPlanned != null
                      ? t("ui.node_details.workers_of_planned", { launched: String(workersLaunched), planned: String(workersPlanned) })
                      : String(workersLaunched ?? workersPlanned)}
                  </dd>
                </>
              )}
            </dl>
            {threadRows.length > 1 && (
              <div className="nd-workers">
                {threadRows.slice(0, 8).map((wRows, idx) => (
                  <div key={idx} className="nd-worker-row">
                    <span className="muted">{t("ui.node_details.worker_rows", { worker: String(idx + 1) })}</span>
                    <span className="nd-worker-bar">
                      <span style={{ width: `${Math.max(3, (wRows / maxWorkerRows) * 100)}%` }} />
                    </span>
                    <span className="num">{count(wRows)}</span>
                  </div>
                ))}
              </div>
            )}
          </section>
        )}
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

      {Object.keys(node.props).length > 0 && (
        <details className="nd-all">
          <summary>
            <ChevronRight size={13} className="chev" /> {t("ui.node_details.all_properties")} <span className="muted">{props.length}</span>
          </summary>
          <label className="search nd-search">
            <Search size={12} />
            <input value={filter} placeholder={t("ui.node_details.find_property")} onChange={(e) => setFilter(e.target.value)} />
          </label>
          <dl className="nd-props">
            {props.map(([k, v]) => (
              <div key={k} className="nd-prop">
                <dt>{k}</dt>
                <dd title={v.length > 80 ? v : undefined}>{propValue(v)}</dd>
              </div>
            ))}
          </dl>
        </details>
      )}
    </div>
  );
}
