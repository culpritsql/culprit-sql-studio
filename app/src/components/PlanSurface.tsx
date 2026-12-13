import "../lib/clipboard";
import "../lib/i18n";

import type { ComponentProps } from "react";
import { PlanSurface as Viewer } from "@culpritsql/plan-viewer";
import { EngineBoundary, EngineContent } from "./EngineBoundary";

type Props = ComponentProps<typeof Viewer>;

export function PlanSurface(props: Props) {
  const { engine } = props.plan;
  return <EngineBoundary key={engine}>
    <EngineContent engine={engine}><Viewer {...props} /></EngineContent>
  </EngineBoundary>;
}
