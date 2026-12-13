import type { Finding } from "../gen/Finding";
import type { Plan } from "../gen/Plan";
import type { PlanNode } from "../gen/PlanNode";
import { allNodes, operatorView } from "@culpritsql/plan-viewer";

export const hottestStep = (plan: Plan): PlanNode | null => allNodes(plan.root).find((n) => n.id === plan.view?.hottest_cost) ?? null;
export const doesRealWork = (plan: Plan): boolean => plan.view?.real_work ?? false;
export const aboutThePlan = (finding: Finding): boolean => finding.facts?.focuses_plan_view === true;
export const rowsRead = (plan: Plan, node: PlanNode): number | null => operatorView(plan, node)?.rows_read ?? node.rows_read;
