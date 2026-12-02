import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import samples from "../../../fixtures/plan-samples.json";
import type { Engine } from "../gen/Engine";
import type { Plan } from "../gen/Plan";
import { fromRust } from "../test/fixtures";
import { PlanSurface } from "./PlanSurface";

test("the viewer still draws the portable tree for an unregistered id", () => {
  // Landing 1: preserve the same generic tree when no native UI modules are registered.
  const plan = fromRust<Plan>(samples.find(({ product }) => product === "postgres")!.plans[0]);
  plan.engine = "unregistered" as Engine;
  const html = renderToStaticMarkup(<PlanSurface plan={plan} look="tree" />);
  expect(html).toContain("plan-surface");
  expect(html).toContain(plan.root.op);
});
