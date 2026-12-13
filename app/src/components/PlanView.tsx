import "../lib/i18n";

import type { ComponentProps } from "react";
import { PlanView as Viewer } from "@culpritsql/plan-viewer";
import { EngineBoundary, EngineContent } from "./EngineBoundary";

type Props = ComponentProps<typeof Viewer>;

export function PlanView(props: Props) {
  const { engine } = props.plan;
  return <EngineBoundary key={engine}>
    <EngineContent engine={engine}><Viewer {...props} /></EngineContent>
  </EngineBoundary>;
}
