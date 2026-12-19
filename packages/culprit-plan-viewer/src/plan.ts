import { DEFAULT_ENGINES } from "./defaults.js";
import type { Translate } from "./messages.js";
import type {
  AnyNativePlan,
  Engine,
  Guess,
  Plan,
  PlanIndexHint,
  PlanInsight,
  PlanNode,
  PlanOperatorView,
  PlanRule,
  PlanViewModel,
  PortablePlan,
  QueryStat,
  Severity,
} from "./types.js";

export function canPlanEstimates(engine: Engine): boolean {
  return Boolean(DEFAULT_ENGINES[engine]?.abilities.plan_estimates);
}

export function genericPlanContextKey(engine: Engine): string {
  return DEFAULT_ENGINES[engine]?.evidence_presentation.generic_plan_context ?? "";
}

export function serverName(engine: Engine, product?: string | null): string {
  const spec = DEFAULT_ENGINES[engine];
  if (!spec) return engine;
  const matched = spec.products.find((p) => p.prefix !== null && product?.startsWith(p.prefix)) ?? spec.products[0];
  return matched?.label ?? spec.label;
}

/** Use the parser's product identity. Display properties may be truncated or supplied by the user. */
export function planEngineName({ engine, facts: { flavor } }: Pick<Plan, "engine"> & { facts: Pick<Plan["facts"], "flavor"> }): string {
  return serverName(engine, flavor);
}

export function allNodes(n: PlanNode, out: PlanNode[] = []): PlanNode[] {
  out.push(n);
  n.children.forEach((c) => allNodes(c, out));
  return out;
}

const nodesCache = new WeakMap<Plan, { source: PlanViewModel; nodes: Map<number, PlanOperatorView> }>();

export function operatorView(plan: Plan | null | undefined, node: PlanNode): PlanOperatorView | null {
  if (!plan?.view) return null;
  let cached = nodesCache.get(plan);
  if (!cached || cached.source !== plan.view) {
    cached = { source: plan.view, nodes: new Map(plan.view.nodes.map((n) => [n.id, n])) };
    nodesCache.set(plan, cached);
  }
  return cached.nodes.get(node.id) ?? null;
}

export const costBasis = (plan: Plan): number => plan.view?.cost_basis ?? 1;
export const uncostedSteps = (plan: Plan): PlanNode[] => allNodes(plan.root).filter((n) => operatorView(plan, n)?.uncosted);
export const stepShare = (plan: Plan, node: PlanNode): number | null => operatorView(plan, node)?.cost_share ?? null;
export const guesses = (plan: Plan): Map<number, Guess> =>
  new Map((plan.view?.nodes ?? []).flatMap((n) => (n.guess ? [[n.id, n.guess] as const] : [])));

export function statedInsightShare(plan: Plan, insight: PlanInsight): number | null {
  return (
    plan.view?.insights.find(
      (i) => i.rule === insight.rule && i.nodes.length === insight.nodes.length && i.nodes.every((id, at) => id === insight.nodes[at]),
    )?.share ?? null
  );
}

export type PlanRuleInput = PlanRule | (string & {});
export type PlanAutomaticIndexInput = Omit<
  NonNullable<PlanNode["facts"]["automatic_index"]>,
  "on_catalog_table"
> & {
  on_catalog_table?: boolean;
};
export type PlanIndexHintInput = Omit<PlanIndexHint, "target"> & {
  target?: PlanIndexHint["target"];
};
export type PlanNodeInput = Omit<PlanNode, "facts" | "children"> & {
  facts: Omit<PlanNode["facts"], "automatic_index"> & {
    automatic_index?: PlanAutomaticIndexInput | null;
  };
  children: Array<PlanNodeInput>;
};
export type PlanInsightInput = Omit<PlanInsight, "rule" | "index_hint"> & {
  rule: PlanRuleInput;
  index_hint?: PlanIndexHintInput | null;
};
export type PlanInsightsInput = Omit<NonNullable<PortablePlan["insights"]>, "items"> & {
  items: Array<PlanInsightInput>;
};
export type PlanViewInput = Omit<PlanViewModel, "insights"> & {
  insights: Array<
    Omit<PlanViewModel["insights"][number], "rule" | "index_hint"> & {
      rule: PlanRuleInput;
      index_hint?: PlanIndexHintInput | null;
    }
  >;
};

/** Portable plan input accepted by viewer components across current and embedded rule sets. */
export type PlanInput = Omit<PortablePlan, "root" | "index_hints" | "insights" | "view"> & {
  plan_version?: 1;
  native?: AnyNativePlan;
  root: PlanNodeInput;
  index_hints: Array<PlanIndexHintInput>;
  insights?: PlanInsightsInput;
  view?: PlanViewInput;
};

/** A saved plan can reuse its computed shares only for the matching query and plan. */
export type PlanQueryIdentity = Pick<QueryStat, "id" | "plan_id">;

const matchesQuery = (plan: Plan, query?: PlanQueryIdentity | null): boolean =>
  !query ||
  !plan.view?.query ||
  (plan.view.query.query_id === query.id &&
    (plan.view.query.plan_id == null || query.plan_id == null || plan.view.query.plan_id === query.plan_id));

export const estRows = (plan: Plan | null | undefined, node: PlanNode): number | null => {
  const view = operatorView(plan, node);
  return view ? view.estimated_rows : node.facts.estimated_rows_unavailable ? null : node.est_rows * Math.max(1, node.est_executions);
};

export const rowsOut = (plan: Plan | null | undefined, node: PlanNode): number | null => {
  const view = operatorView(plan, node);
  return view ? view.rows_out : node.act_rows ?? estRows(plan, node);
};

export const estRowsForRuns = (plan: Plan | null | undefined, node: PlanNode): number | null => {
  const view = operatorView(plan, node);
  return view ? view.estimated_rows_for_runs : node.act_executions == null ? estRows(plan, node) : null;
};

export const operatorRuns = (plan: Plan | null | undefined, node: PlanNode): number | null => {
  const view = operatorView(plan, node);
  return view
    ? view.runs
    : node.facts.estimated_rows_unavailable
      ? node.act_executions
      : node.act_executions == null
        ? Math.max(1, node.est_executions)
        : null;
};

export const misestimate = (plan: Plan | null | undefined, node: PlanNode): number | null => operatorView(plan, node)?.misestimate ?? null;

const SEVERITY_RANK: Record<Severity, number> = { high: 3, medium: 2, low: 1 };

export function bySeverity(a: PlanInsight, b: PlanInsight): number {
  return SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] || b.impact - a.impact;
}

export function insightsByNode(plan: Plan): Map<number, PlanInsight[]> {
  const map = new Map<number, PlanInsight[]>();
  (plan.insights?.items ?? []).forEach((i) =>
    i.nodes.forEach((id) => {
      const list = map.get(id) ?? [];
      list.push(i);
      list.sort(bySeverity);
      map.set(id, list);
    }),
  );
  return map;
}

export function isWrapper(n: PlanNode, total: number): boolean {
  if (n.children.length !== 1 || n.warnings.length > 0) return false;
  const free = n.self_cost / total < 0.001;
  const op = n.op.toLowerCase();
  return free && (op === "query block" || op === "compute scalar" || op === "query" || op === "result" || op === "stream results");
}

export function shortPredicate(text: string): string {
  return text
    .replace(/(\[[^\]]+\]\.)+(?=\[)/g, "")
    .replace(/\b\w+\.\w+\.(?=\w)/g, "")
    .replace(/[[\]]/g, "")
    .replace(/\s*(>=|<=|<>|=|<|>)\s*/g, " $1 ")
    .replace(/\s+/g, " ")
    .trim();
}

export type Shares = {
  basis: "time" | "cost";
  own: Map<number, number>;
  subtree: Map<number, number>;
  stated: Map<number, number | null>;
  statedSubtree: Map<number, number | null>;
  note: string | null;
  hottest: PlanNode | null;
  ms: Map<number, number>;
  total: number;
};

export function planPresentation(t: Translate) {
  function noShareReason(plan: Plan, node: PlanNode, query?: PlanQueryIdentity | null): string | null {
    if (!plan.view) return t("ui.plan_format.missing_view");
    return matchesQuery(plan, query) ? operatorView(plan, node)?.no_share_reason ?? null : t("ui.plan_format.other_measurements");
  }

  function findingNoShareReason(plan: Plan, node: PlanNode, query?: PlanQueryIdentity | null): string | null {
    if (!plan.view) return t("ui.plan_format.missing_view");
    return matchesQuery(plan, query) ? operatorView(plan, node)?.finding_no_share_reason ?? null : t("ui.plan_format.other_measurements");
  }

  function sharesNote(plan: Plan, query?: PlanQueryIdentity | null): string | null {
    if (!plan.view) return t("ui.plan_format.missing_view");
    return matchesQuery(plan, query) ? plan.view.cost_note : t("ui.plan_format.other_measurements");
  }

  function planKindLabel(plan: Pick<Plan, "kind">): string {
    switch (plan.kind) {
      case "actual": return t("ui.common.plan_kind.actual");
      case "compiled": return t("ui.common.plan_kind.compiled");
      case "estimated": return t("ui.common.plan_kind.estimated");
      case "generic": return t("ui.common.plan_kind.generic");
    }
  }

  function predicateLabel(kind: "filter" | "seek", predicate: string): string {
    return kind === "seek"
      ? t("ui.common.plan_seek", { predicate: shortPredicate(predicate) })
      : t("ui.common.plan_filter", { predicate: shortPredicate(predicate) });
  }

  function planShares(plan: Plan, query?: PlanQueryIdentity | null): Shares {
    const view = plan.view;
    const timed = plan.kind === "actual" && view?.kind === "actual" && view.timed_total_ms != null;
    const entries = view?.nodes ?? [];
    const nodes = allNodes(plan.root);
    const own = new Map(entries.map((n) => [n.id, timed ? n.time_share ?? 0 : n.layout_own_share]));
    const subtree = new Map(entries.map((n) => [n.id, timed ? n.subtree_time_share ?? 0 : n.layout_subtree_share]));
    const stated = new Map(entries.map((n) => [n.id, timed ? n.time_share : n.cost_share]));
    const statedSubtree = new Map(entries.map((n) => [n.id, timed ? n.subtree_time_share : n.subtree_cost_share]));
    const hot = timed ? view?.hottest_time : view?.hottest_cost;
    return {
      basis: timed ? "time" : "cost",
      own,
      subtree,
      stated,
      statedSubtree,
      hottest: nodes.find((n) => n.id === hot) ?? null,
      ms: new Map(entries.flatMap((n) => (timed && n.own_ms != null ? [[n.id, n.own_ms] as const] : []))),
      note: timed ? view?.time_note ?? null : sharesNote(plan, query),
      total: (timed ? view?.timed_total_ms : view?.cost_basis) ?? 1,
    };
  }

  return { noShareReason, findingNoShareReason, sharesNote, planKindLabel, predicateLabel, planShares };
}

export type ActualFacts = {
  triggers: { name: string; relation: string | null; ms: number; calls: number | null }[];
  elapsedMs: number | null;
  cpuMs: number | null;
  logicalReads: number | null;
  physicalReads: number | null;
  rows: number | null;
  grantedKb: number | null;
  usedKb: number | null;
  spilled: boolean;
  spillPages: number;
  timed: boolean;
  slowest: { node: PlanNode; ms: number; share: number } | null;
  worstEstimate: { node: PlanNode; factor: number } | null;
  skew: { node: PlanNode; busiest: number; threads: number } | null;
  lastRunAt: string | null;
  workers: number | null;
};

export function actualFacts(plan: Plan): ActualFacts | null {
  const actual = plan.kind === "actual" && plan.view?.kind === "actual" ? plan.view.actual : null;
  if (!actual) return null;
  const nodes = allNodes(plan.root);
  const node = (id: number | null) => nodes.find((n) => n.id === id) ?? null;
  const slowest = node(actual.slowest_node);
  const worst = node(actual.worst_estimate_node);
  const skew = actual.skew ? node(actual.skew.node) : null;
  const share = plan.view?.nodes.find((n) => n.id === actual.slowest_node)?.time_share;
  return {
    triggers: actual.triggers.map((tr) => ({ name: tr.name, relation: tr.relation, ms: tr.time_ms, calls: tr.calls })),
    elapsedMs: actual.elapsed_ms,
    cpuMs: actual.cpu_ms,
    logicalReads: actual.logical_reads,
    physicalReads: actual.physical_reads,
    rows: actual.rows,
    grantedKb: actual.memory_granted_kb,
    usedKb: actual.memory_used_kb,
    spilled: actual.spilled,
    spillPages: actual.spill_pages ?? 0,
    timed: actual.timed,
    slowest: slowest && actual.slowest_ms != null && share != null ? { node: slowest, ms: actual.slowest_ms, share } : null,
    worstEstimate: worst && actual.worst_estimate != null ? { node: worst, factor: actual.worst_estimate } : null,
    skew: skew && actual.skew ? { node: skew, busiest: actual.skew.busiest, threads: actual.skew.threads } : null,
    lastRunAt: actual.last_run_at,
    workers: actual.workers,
  };
}
