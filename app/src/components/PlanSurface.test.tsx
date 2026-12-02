import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import samples from "../../../fixtures/plan-samples.json";
import type { Plan } from "../gen/Plan";
import { seventh, withSeventhProfile, unknownEngine } from "../test/seventh-engine";
import { UnsupportedEngineError } from "../lib/engines";
import { fromRust } from "../test/fixtures";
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
