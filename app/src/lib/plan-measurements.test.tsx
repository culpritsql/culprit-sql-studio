import { ActualSummary, NodeDetails, PlanSurface, PlanView, PlanViewerHostProvider, type DocdbMetrics } from "@culpritsql/plan-viewer";
import { expect, test } from "bun:test";
import type { ReactNode } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import samples from "../../../fixtures/plan-view.sample.json";
import type { Plan } from "../gen/Plan";
import { fromRust, partial } from "../test/fixtures";
import { when } from "./format";
import * as i18n from "./i18n";

function triggerPlan() {
  return fromRust<Plan>(samples.find(({ name }) => name === "triggers")!.plan);
}

function measuredPlan() {
  const plan = triggerPlan();
  plan.total_cost = 1.25;
  plan.root.facts.sort_space_kb = 1536;
  plan.root.facts.wal_bytes = 2560;
  plan.root.props["WAL Bytes"] = "999999";
  return plan;
}

function renderWithAppLanguage(children: ReactNode) {
  return renderToStaticMarkup(<PlanViewerHostProvider i18n={i18n}>{children}</PlanViewerHostProvider>);
}

function details(plan: Plan) {
  return renderWithAppLanguage(<NodeDetails plan={plan} node={plan.root} share={null} />);
}

test("plan cost, grant sizes, sort space and byte counters use the active locale and retain their precision", async () => {
  const language = i18n.language();
  await i18n.registerCatalogs({
    xy: {
      _meta: { name: "Test", english_name: "Test", plural: "fr", decimal: ",", group: "." },
      "ui.format.bytes.kb": "{value} Ko",
      "ui.format.bytes.mb": "{value} Mo",
      "ui.format.bytes.gb": "{value} Go",
    },
  });
  const plan = measuredPlan();
  try {
    await i18n.setLanguage("xy");
    expect(renderWithAppLanguage(<PlanView plan={plan} />)).toContain("cost 1,250");
    expect(renderWithAppLanguage(<ActualSummary plan={plan} />)).toContain("1,0 Mo");
    expect(renderToStaticMarkup(<ActualSummary plan={plan} />)).toContain("1.0 MB");
    const html = details(plan);
    expect(html).toContain("1,5 Mo");
    expect(html).toContain("2,5 Ko");
    plan.total_cost = 250.5;
    plan.root.facts.sort_space_kb = 11 * 1024;
    plan.root.facts.wal_bytes = 1.5 * 1024 ** 3;
    expect(renderWithAppLanguage(<PlanView plan={plan} />)).toContain("cost 250,5");
    expect(details(plan)).toContain("11 Mo");
    expect(details(plan)).toContain("1,5 Go");
  } finally {
    await i18n.setLanguage(language);
  }
});

test("an unused memory grant shows its numbers and claims nothing about other queries", () => {
  const plan = triggerPlan();
  const actual = plan.view!.actual!;
  Object.assign(actual, { memory_granted_kb: 100 * 1024, memory_used_kb: 1024 });
  const html = renderToStaticMarkup(<ActualSummary plan={plan} />);
  const memory = /<div class="as-memory".*?<\/div>/.exec(html)![0].replace(/<[^>]+>/g, "|").split("|").filter(Boolean);
  expect(memory).toEqual(["Memory", "used ", "1.0 MB", " of 100 MB granted"]);
  expect(html).toContain("width:1%");
});

test("the CPU time spent in functions stands beside the CPU time of the query", () => {
  const plan = triggerPlan();
  const stats = () => {
    const html = renderToStaticMarkup(<ActualSummary plan={plan} />);
    return [...html.matchAll(/<span class="as-stat"[^>]*>.*?<b>(.*?)<\/b><span>(.*?)<\/span>/g)].map(([, value, label]) => `${value} ${label}`);
  };
  Object.assign(plan.view!.actual!, { cpu_ms: 900, udf_cpu_ms: 500 });
  expect(stats().slice(0, 2)).toEqual(["900 ms CPU", "500 ms CPU in functions"]);
  for (const none of [0, undefined]) {
    plan.view!.actual!.udf_cpu_ms = none;
    expect(stats().join()).not.toContain("in functions");
  }
});

test("a kept plan says when the last completed run started and whose rows it can hold", () => {
  const plan = triggerPlan();
  const html = () => renderToStaticMarkup(<ActualSummary plan={plan} />);
  expect(html()).not.toContain("completed run");
  for (const timed of [false, true]) {
    Object.assign(plan.view!.actual!, { timed, last_run_at: "2026-10-11T12:00:00Z" });
    const { short, full } = when("2026-10-11T12:00:00Z");
    const [, title, said] = /<p class="as-note" title="([^"]*)">([^<]*completed run[^<]*)<\/p>/.exec(html())!;
    expect(said!.replace("&#x27;", "'")).toBe(`The last completed run started ${short}. The rows can come from a newer run that hasn't completed.`);
    expect(title).toBe(full);
  }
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
  expect(unknown).not.toContain(i18n.t("ui.node_details.io_read_time"));
  expect(unknown).not.toContain(i18n.t("ui.node_details.io_write_time"));
  expect(unknown).not.toContain(i18n.t("ui.node_details.filtered_out"));
  expect(unknown).not.toContain(i18n.t("ui.node_details.wal_bytes"));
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

test("operator warnings survive absent runtime groups and measured zeroes stay distinct from missing counters", () => {
  const plan = triggerPlan();
  const node = plan.root;
  node.props = {};
  node.warnings = ["spill"];
  node.runtime = { logical_reads: null, physical_reads: null, cpu_ms: null, spill_pages: 0, thread_rows: [9] };
  const absent = details(plan);
  expect(absent).toContain(i18n.t("ui.node_details.warning.spill"));
  expect(absent).not.toContain("Buffers &amp; I/O");
  expect(absent).not.toContain(i18n.t("ui.node_details.parallelism"));
  expect(absent).not.toContain('class="nd-all"');

  node.runtime.logical_reads = 0;
  node.runtime.cpu_ms = 0;
  node.facts.workers_planned = 3;
  node.facts.workers_launched = 0;
  const measured = details(plan);
  expect(measured).toContain("Buffers / pages read</dt><dd>0</dd>");
  expect(measured).toContain("CPU time</dt><dd>0 ms</dd>");
  expect(measured).toContain("Workers launched</dt><dd>0 of 3</dd>");
  expect(measured).not.toContain('class="nd-workers"');
  expect(measured).not.toContain(i18n.t("ui.node_details.from_cache"));
  expect(measured).not.toContain(i18n.t("ui.node_details.spill_pages"));
});

test("operator I/O, workers and raw properties use the viewer host even without estimates", () => {
  const plan = measuredPlan();
  plan.root.runtime = {
    logical_reads: 8, physical_reads: 2, cpu_ms: 1.5, spill_pages: 1,
    thread_rows: [1500, 0, 1, 2, 3, 4, 5, 6, 3000],
  };
  plan.root.props = { Zulu: "last", Alpha: "1234", Empty: "", "Workers Launched": "999" };
  const html = renderToStaticMarkup(
    <PlanViewerHostProvider i18n={{
      t: (key, args) => key.startsWith("ui.node_details.") ? `Scoped ${i18n.t(key, args)}` : i18n.t(key, args),
      language: () => "fr",
      locale: () => ({ plural: "fr", decimal: ",", group: "." }),
      subscribe: () => () => {},
    }}>
      <NodeDetails plan={plan} node={plan.root} share={null} estimates={false} />
    </PlanViewerHostProvider>,
  );
  expect(html).toContain("Scoped From cache</dt><dd>6 (48 KB)</dd>");
  expect(html).toContain("Scoped CPU time</dt><dd>1,5 ms</dd>");
  expect(html).toContain("Scoped Cache 75%");
  expect(html).toContain("Scoped Worker 1");
  expect(html.match(/class="nd-worker-row"/g)).toHaveLength(8);
  expect(html).toContain('class="nd-worker-bar"><span style="width:50%"');
  expect(html).toContain('class="num">1,5K</span>');
  expect(html).toContain('placeholder="Scoped Find a property"');
  expect(html).toContain("<dt>Alpha</dt><dd>1.234</dd>");
  expect(html.indexOf("<dt>Zulu</dt>")).toBeGreaterThan(html.indexOf("<dt>Alpha</dt>"));
  expect(html.match(/class="nd-prop"/g)).toHaveLength(2);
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
  expect(details(plan)).not.toContain(i18n.t("ui.docdb_work.title"));
});
