import type { ReactElement } from "react";
import {
  DeadlockGraph,
  DeadlockViewer,
  ExtendedEventsViewer,
  NodeDetails,
  NodeProps,
  PlanCanvas,
  PlanDiagram,
  PlanDiffViewer,
  PlanInsights,
  PlanObjects,
  PlanOperations,
  PlanRaw,
  PlanSurface,
  PlanTree,
  PlanView,
  PlanViewer,
  actualFacts,
  allNodes,
  planShares,
  tokenizeSql,
  type ActualFacts,
  type Shares,
  type SqlToken,
  type AnyNativePlan,
  type Deadlock,
  type ExtendedEventsBatch,
  type Plan,
  type PlanDiff,
  type PlanNodeNames,
  type PortablePlan,
} from "../pkg/index.js";

// Type-only NodeNext consumer contract check: verifies closed generated declarations without app/ or Tauri.
export function verifyViewerContract(
  plan: Plan,
  diff: PlanDiff,
  deadlock: Deadlock,
  events: ExtendedEventsBatch,
): ReactElement[] {
  const portable: PortablePlan = plan;
  const native: AnyNativePlan | undefined = plan.native;
  const names: PlanNodeNames | undefined = portable.root.names;
  const measurements: ActualFacts | null = actualFacts(plan);
  const shares: Shares = planShares(plan);
  const tokens: SqlToken[] = tokenizeSql(allNodes(plan.root)[0]?.op ?? "");
  void native; void names; void measurements; void shares; void tokens;
  return [
    <PlanViewer key="pv" plan={plan} defaultLook="diagram" theme="dark" />,
    <PlanCanvas key="pc" plan={plan} lens="time" showInsights={false} height={480} theme="dark" />,
    <PlanDiffViewer key="pdv" a={plan} b={plan} diff={diff} nameA="Before" nameB="After" />,
    <DeadlockViewer key="dv" deadlock={deadlock} />,
    <ExtendedEventsViewer key="xev" batch={events} title="system_health.xel" theme="dark" />,
    <PlanSurface key="ps" plan={plan} look="objects" />,
    <PlanDiagram key="pd" plan={plan} showInsights={false} showProps={false} />,
    <PlanTree key="ptree" plan={plan} showHeader={false} showActualSummary={false} showProps={false} showInsights={false} />,
    <PlanView key="pt" plan={plan} />,
    <PlanOperations key="po" plan={plan} selectedId={null} onSelect={() => {}} />,
    <PlanObjects key="pobj" plan={plan} selectedId={null} onSelect={() => {}} />,
    <PlanRaw key="praw" plan={plan} />,
    <NodeDetails key="nd" plan={plan} node={plan.root} share={1} theme="dark" />,
    <NodeProps key="np" plan={plan} node={plan.root} share={1} />,
    <PlanInsights key="pi" plan={plan} onSelectNode={() => {}} />,
    <DeadlockGraph key="dg" deadlock={deadlock} showLegend={false} theme="dark" />,
  ];
}

// Native panels and their data remain public after moving behind the engine registry.
export { DocdbWork, PlanTypeSchema } from "../pkg/index.js";
export type {
  ClickHousePlanFacts, DocdbMetrics, MssqlExtendedEventKind, MssqlExtendedEventObservation, MssqlPlanFacts, YugabytePlanFacts,
} from "../pkg/index.js";
