import type { Plan, PlanInsight, PlanNode, PlanViewModel } from "./types.js";

/** A viewer renders operator measurements. Index design evidence belongs to the advisor. */
export type ViewerNode = Omit<PlanNode, "facts" | "children"> & {
  facts: Omit<PlanNode["facts"], "automatic_index">;
  children: ViewerNode[];
};

/** A rule identifies an insight and its measured share. Its meaning stays with the check owner. */
export type ViewerInsight = Omit<PlanInsight, "rule" | "index_hint"> & { rule: string };
type InsightShare = Pick<ViewerInsight, "rule" | "nodes"> & Pick<PlanViewModel["insights"][number], "share">;

export type ViewerPlan = Pick<
  Plan,
  "engine" | "kind" | "statement" | "total_cost" | "warnings" | "facts" | "native" | "raw"
> & {
  root: ViewerNode;
  insights?: Pick<NonNullable<Plan["insights"]>, "note"> & { items: ViewerInsight[] };
  view?: Omit<PlanViewModel, "insights"> & { insights: InsightShare[] };
};
