import "../lib/i18n";
export { NodeProps, planKindLabel, predicateLabel, shortPredicate } from "../../../packages/culprit-plan-viewer/src/PlanView";

import type { ComponentProps } from "react";
import { PlanView as Viewer } from "../../../packages/culprit-plan-viewer/src/PlanView";
import { EngineBoundary, EngineContent } from "./EngineBoundary";

type Props = ComponentProps<typeof Viewer>;

export function PlanView(props: Props) {
  const { engine } = props.plan;
  return <EngineBoundary key={engine}>
    <EngineContent engine={engine}><Viewer {...props} /></EngineContent>
  </EngineBoundary>;
}
