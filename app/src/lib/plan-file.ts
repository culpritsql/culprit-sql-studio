import type { Plan } from "../gen/Plan";

export type ImportedPlan = Omit<Plan, "insights" | "view"> & { insights?: unknown; view?: unknown };

export function planEvidence({ insights: _insights, view: _view, ...plan }: ImportedPlan): Plan {
  return plan;
}

/** Desktop readers recompute advice. Keep the restrictions they need when scan context or SQL is unavailable. */
export function planForFile(plan: Plan): Plan {
  const saved = planEvidence(plan);
  const { insights } = plan;
  if (!insights) return saved;

  const contextual = insights.scan_context !== false;
  const items = insights.items
    .filter((item) => contextual || item.scan_context !== false || item.fix_sql == null)
    .map((item) => ({ ...item, fix_sql: null }));
  if (contextual || items.length) saved.insights = { ...insights, items };
  return saved;
}
