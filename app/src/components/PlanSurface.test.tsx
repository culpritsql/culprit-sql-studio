import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import samples from "../../../fixtures/plan-samples.json";
import type { Plan } from "../gen/Plan";
import { seventh, withSeventhProfile, unknownEngine } from "../test/seventh-engine";
import { UnsupportedEngineError } from "../lib/engines";
import { fromRust } from "../test/fixtures";
import { NodeDetails } from "@culpritsql/plan-viewer";
import { PlanSurface } from "./PlanSurface";

test("the viewer still draws the portable tree for an admitted id with no UI registration", () => withSeventhProfile(() => {
  // Landing 1: preserve the same generic tree when no native UI modules are registered.
  const plan = fromRust<Plan>(samples.find(({ product }) => product === "postgres")!.plans[0]);
  plan.engine = seventh;
  const html = renderToStaticMarkup(<PlanSurface plan={plan} look="tree" />);
  expect(html).toContain("plan-surface");
  expect(html).toContain(plan.root.op);
}));

test("an engine without facts raises the typed refusal at the app's plan surface", () => {
  const plan = fromRust<Plan>(samples.find(({ product }) => product === "postgres")!.plans[0]);
  plan.engine = unknownEngine;
  expect(() => renderToStaticMarkup(<PlanSurface plan={plan} look="tree" />)).toThrow(UnsupportedEngineError);
});

test("DocDB work keeps execution and operator-loop facts separate", () => {
  const plan = fromRust<Plan>(samples.find(({ product }) => product === "yugabyte")!.plans[0]);
  const surface = renderToStaticMarkup(<PlanSurface plan={plan} look="raw" />);
  expect(surface).toContain("DocDB work");
  expect(surface).toContain("This measured execution");
  const detail = renderToStaticMarkup(<NodeDetails plan={plan} node={plan.root} share={null} />);
  expect(detail).toContain("DocDB work");
  expect(detail).toContain("Average per operator loop");
  const other = { ...plan.root, id: plan.root.id + 1 };
  expect(renderToStaticMarkup(<NodeDetails plan={plan} node={other} share={null} />)).not.toContain("DocDB work");
});
