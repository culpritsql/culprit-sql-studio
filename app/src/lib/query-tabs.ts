import { remember, rememberedChoice } from "./prefs";
import type { QueryStat } from "./report-workload";

export type DetailTab = "summary" | "plan";
const TAB_KEY = "culprit.query.tab";

export function rememberedTab(): DetailTab {
  return rememberedChoice<DetailTab>(TAB_KEY, "summary", ["summary", "plan"]);
}

/** Open Queries on this tab next time it shows a query (the dashboard opens a query on its plan). The plans a query
 * used are listed on its Plan tab, so "history" opens that. */
export function rememberQueryTab(tab: DetailTab | "history"): void {
  remember(TAB_KEY, tab === "history" ? "plan" : tab);
}

export function initialQueryPlanId(query: QueryStat): string | null {
  return query.plan_history?.kind === "cache" ? null : query.plan_id ?? query.plans[0]?.id ?? null;
}
