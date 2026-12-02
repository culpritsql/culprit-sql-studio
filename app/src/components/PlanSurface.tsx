import "../lib/clipboard";
import "../lib/i18n";
import "./plan-type-schema.css";
export { LookToggle, rememberedLook, rememberLook, type PlanLook } from "../../../packages/culprit-plan-viewer/src/PlanSurface";

import type { ComponentProps } from "react";
import { PlanSurface as Viewer } from "../../../packages/culprit-plan-viewer/src/PlanSurface";
import { EngineBoundary, EngineContent } from "./EngineBoundary";

type Props = ComponentProps<typeof Viewer>;

export function PlanSurface(props: Props) {
  const { engine } = props.plan;
  return <EngineBoundary key={engine}>
    <EngineContent engine={engine}><Viewer {...props} /></EngineContent>
  </EngineBoundary>;
}
