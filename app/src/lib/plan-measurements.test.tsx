import { ActualSummary, NodeDetails, PlanSurface, PlanView, type DocdbMetrics } from "@culpritsql/plan-viewer";
import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import samples from "../../../fixtures/plan-view.sample.json";
import type { Plan } from "../gen/Plan";
import { fromRust, partial } from "../test/fixtures";
import { registerCatalogs, setLanguage, t } from "./i18n";

function measuredPlan() {
  const plan = fromRust<Plan>(samples.find(({ name }) => name === "triggers")!.plan);
  plan.total_cost = 1.25;
  plan.root.facts.sort_space_kb = 1536;
  plan.root.facts.wal_bytes = 2560;
  plan.root.props["WAL Bytes"] = "999999";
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
    plan.root.facts.wal_bytes = 1.5 * 1024 ** 3;
    expect(renderToStaticMarkup(<PlanView plan={plan} />)).toContain("cost 250,5");
    expect(details(plan)).toContain("11 Mo");
    expect(details(plan)).toContain("1,5 Go");
  } finally {
    setLanguage("en");
  }
  expect(renderToStaticMarkup(<ActualSummary plan={plan} />)).toContain("1.0 MB");
});

test("operator costs require the parser’s ratio even when raw display properties disagree", () => {
  const plan = fromRust<Plan>(samples.find(({ name }) => name === "wide-read")!.plan);
  plan.root.props.EstimateCPU = "999";
  plan.root.props.EstimateIO = "1";
  delete plan.root.facts.estimated_cpu_share;
  expect(details(plan)).not.toContain('class="nd-split-legend"');
  plan.root.facts.estimated_cpu_share = 0.25;
  expect(details(plan)).toContain("CPU 25% · I/O 75% of the estimate");
  plan.root.facts.estimated_cpu_share = 0;
  expect(details(plan)).toContain("CPU 0% · I/O 100% of the estimate");
});

test("filter and I/O details preserve measured zeroes and ignore untyped display strings", () => {
  const plan = measuredPlan();
  const facts = plan.root.facts;
  delete facts.io_read_ms;
  delete facts.io_write_ms;
  delete facts.rows_removed_by_filter;
  delete facts.wal_bytes;
  Object.assign(plan.root.props, {
    "I/O Read Time": "999", "I/O Write Time": "999", "WAL Bytes": "999", "Rows Removed by Filter": "999",
  });
  const unknown = details(plan);
  expect(unknown).not.toContain(t("ui.node_details.io_read_time"));
  expect(unknown).not.toContain(t("ui.node_details.io_write_time"));
  expect(unknown).not.toContain(t("ui.node_details.filtered_out"));
  expect(unknown).not.toContain(t("ui.node_details.wal_bytes"));
  facts.io_read_ms = 0;
  facts.io_write_ms = 2.5;
  facts.rows_removed_by_filter = 7;
  facts.wal_bytes = 0;
  const measured = details(plan);
  expect(measured).toContain("I/O read time</dt><dd>0 ms</dd>");
  expect(measured).toContain("I/O write time</dt><dd>2.5 ms</dd>");
  expect(measured).toContain("Thrown away by the filter</dt><dd>7</dd>");
  expect(measured).toContain("WAL written</dt><dd>0 B</dd>");
  expect(measured).not.toContain("999");
});

test("native storage separates the whole execution from the exact selected operator", () => {
  const plan = measuredPlan();
  plan.engine = "yugabyte";
  const execution = partial<DocdbMetrics>({ rows_scanned: 17 });
  const operator = partial<DocdbMetrics>({ rows_scanned: 31 });
  const nodes = { [String(plan.root.id)]: operator };
  plan.native = { engine: "yugabyte", facts: { docdb: execution, nodes } };
  const page = renderToStaticMarkup(<PlanSurface plan={plan} look="tree" />);
  expect(page).toContain("This measured execution");
  expect(page).toContain('class="beyond-value">17</span>');
  const selected = details(plan);
  expect(selected).toContain("Average per operator loop");
  expect(selected).toContain('class="beyond-value">31</span>');
  expect(selected).not.toContain('class="beyond-value">17</span>');
  delete plan.native.facts.nodes;
  expect(details(plan)).not.toContain(t("ui.docdb_work.title"));
});
