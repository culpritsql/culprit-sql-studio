import type { Finding } from "../gen/Finding";
import type { Plan } from "../gen/Plan";
import type { PlanNode } from "../gen/PlanNode";
import "./i18n";
import { allNodes, operatorView, stepShare } from "../../../packages/culprit-plan-viewer/src/host";

export type { Guess } from "../gen/Guess";
export {
  allNodes,
  bySeverity,
  cost,
  costBasis,
  estRows,
  estRowsForRuns,
  exact,
  findingNoShareReason,
  guesses,
  insightsByNode,
  isWrapper,
  misestimate,
  noShareReason,
  operatorRuns,
  operatorView,
  propValue,
  rows,
  rowsOut,
  sharesNote,
  statedInsightShare,
  stepShare,
  uncostedSteps,
} from "../../../packages/culprit-plan-viewer/src/host";

export const weighed = (plan: Plan): boolean => plan.view?.weighed ?? false;
export const statesShares = (plan: Plan): boolean => plan.view?.states_shares ?? false;
export const hasGuess = (plan: Plan): boolean => (plan.view?.nodes ?? []).some((n) => n.guess != null);
export const subtreeShare = (plan: Plan, node: PlanNode): number | null => operatorView(plan, node)?.subtree_cost_share ?? null;
export const findingStepShare = stepShare;
export const hottestStep = (plan: Plan): PlanNode | null => allNodes(plan.root).find((n) => n.id === plan.view?.hottest_cost) ?? null;
export const doesRealWork = (plan: Plan): boolean => plan.view?.real_work ?? false;
export const aboutThePlan = (finding: Finding): boolean => finding.facts?.focuses_plan_view === true;
export const rowsRead = (plan: Plan, node: PlanNode): number | null => operatorView(plan, node)?.rows_read ?? node.rows_read;
