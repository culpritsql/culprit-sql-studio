import { ActualSummary, NodeDetails, PlanView } from "@culpritsql/plan-viewer";
import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import samples from "../../../fixtures/plan-view.sample.json";
import type { Plan } from "../gen/Plan";
import { fromRust } from "../test/fixtures";
import { registerCatalogs, setLanguage } from "./i18n";

function measuredPlan() {
  const plan = fromRust<Plan>(samples.find(({ name }) => name === "triggers")!.plan);
  plan.total_cost = 1.25;
  plan.root.facts.sort_space_kb = 1536;
  plan.root.props["WAL Bytes"] = "2560";
  return plan;
}

function details(plan: Plan) {
  return renderToStaticMarkup(<NodeDetails plan={plan} node={plan.root} share={null} />);
}

test("plan cost, grant sizes, sort space and byte counters use the active locale and retain their precision", () => {
  registerCatalogs({
    xy: {
      _meta: { name: "Test", english_name: "Test", plural: "fr", decimal: ",", group: "." },
      "ui.format.bytes.kb": "{value} Ko",
      "ui.format.bytes.mb": "{value} Mo",
      "ui.format.bytes.gb": "{value} Go",
    },
  });
  const plan = measuredPlan();
  try {
    setLanguage("xy");
    expect(renderToStaticMarkup(<PlanView plan={plan} />)).toContain("cost 1,250");
    expect(renderToStaticMarkup(<ActualSummary plan={plan} />)).toContain("1,0 Mo");
    const html = details(plan);
    expect(html).toContain("1,5 Mo");
    expect(html).toContain("2,5 Ko");
    plan.total_cost = 250.5;
    plan.root.facts.sort_space_kb = 11 * 1024;
    plan.root.props["WAL Bytes"] = String(1.5 * 1024 ** 3);
    expect(renderToStaticMarkup(<PlanView plan={plan} />)).toContain("cost 250,5");
    expect(details(plan)).toContain("11 Mo");
    expect(details(plan)).toContain("1,5 Go");
  } finally {
    setLanguage("en");
  }
  expect(renderToStaticMarkup(<ActualSummary plan={plan} />)).toContain("1.0 MB");
});
