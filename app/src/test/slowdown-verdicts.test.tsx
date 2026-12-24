// Whether something got slower is decided once, in Rust. Each view below gets a verdict its own numbers contradict:
// a view that decides again shows the numbers' answer and fails here.
import { PlanDiffViewer, PlanViewerHostProvider } from "@culpritsql/plan-viewer";
import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { ChangesSummary } from "../components/WhatChanged";
import samples from "../../../fixtures/plan-view.sample.json";
import recorded from "../../../fixtures/window-comparison.sample.json";
import type { Plan } from "../gen/Plan";
import type { PlanDiff } from "../gen/PlanDiff";
import type { QueryChange } from "../gen/QueryChange";
import type { WarehouseWindowComparison } from "../gen/WarehouseWindowComparison";
import * as i18n from "../lib/i18n";
import type { Changes } from "../lib/report-events";
import { ChangedFindings, SlowerQueries } from "../views/archives/ArchiveWindowCompare";
import { fromRust, partial } from "./fixtures";
import { windowComparisonCase } from "./warehouse-windows";

const { t } = i18n;
const period = (mean_ms: number) => ({ executions: 20, total_ms: 20 * mean_ms, mean_ms, min_ms: null, max_ms: null });
const query = (status: QueryChange["status"], recent: number): QueryChange => partial<QueryChange>({
  query_id: status, text: `SELECT '${status}'`, headline: `HEADLINE ${status}`, status,
  baseline: period(10), recent: period(recent), ratio: recent / 10,
});
const comparison = (queries: QueryChange[] | null, qualifications: string[] = []): WarehouseWindowComparison => ({
  ...windowComparisonCase({
    resource: { namespace_id: "a".repeat(64), database: "b".repeat(64) },
    baseline: { from: "2026-11-22T08:00:00Z", until: "2026-11-22T09:00:00Z" },
    recent: { from: "2026-11-22T09:00:00Z", until: "2026-11-22T10:00:00Z" }, as_of: "2026-11-22T12:00:00Z",
  }),
  populations: [{ engine: "mssql", population: { kind: "unpartitioned" }, queries, gaps: [] }], qualifications,
});

test("the archive comparison lists the queries the server calls slower, in its words", () => {
  const html = renderToStaticMarkup(<SlowerQueries comparison={comparison([query("unchanged", 90), query("regressed", 10.1)])} />);
  expect(html).toContain("HEADLINE regressed");
  expect(html).not.toContain("HEADLINE unchanged");
  expect(html).toContain(t("ui.archives.window_compare.slower_count", { slower: 1 }));
});

test("the archive viewer says of a recorded reply what the server judged", () => {
  const reply = fromRust<WarehouseWindowComparison>(recorded);
  const queries = reply.populations.flatMap((population) => population.queries ?? []);
  const slower = queries.filter((judged) => judged.status === "regressed");
  expect(slower.length).toBeGreaterThan(0);
  const html = renderToStaticMarkup(<SlowerQueries comparison={reply} />);
  for (const judged of slower) expect(html).toContain(judged.headline);
  expect(html).toContain(t("ui.archives.window_compare.slower_count", { slower: slower.length }));
});

test("windows the server did not compare never read as no slower queries", () => {
  const html = renderToStaticMarkup(<SlowerQueries comparison={comparison(null, ["REASON"])} />);
  expect(html).toContain("REASON");
  expect(html).not.toContain(t("ui.archives.window_compare.slower_count", { slower: 0 }));
});

test("the window comparison says how many findings it couldn't compare", () => {
  const said = (uncompared: number) => renderToStaticMarkup(<ChangedFindings newFindings={[]} resolvedFindings={[]} uncompared={uncompared} />).replaceAll("&#x27;", "'");
  expect(said(2)).toContain(t("ui.archives.window_compare.uncompared", { n: 2 }));
  expect(said(0)).toBe(`<p>${t("ui.archives.window_compare.summary", { added: 0, resolved: 0 })}</p>`);
});

test("the workload's factor and its colour are the server's", () => {
  const summary = (workload: Changes["workload"]) => renderToStaticMarkup(<ChangesSummary changes={partial<Changes>({
    source: "native-intervals", baseline_coverage: 1, queries: [], workload,
    baseline: { start: "2026-11-21T06:00:00Z", end: "2026-11-21T07:00:00Z" },
    recent: { start: "2026-11-21T07:00:00Z", end: "2026-11-21T08:00:00Z" },
    baseline_total: period(10), recent_total: period(90),
  })} />);
  expect(summary({ ratio: 1.1, direction: "same" })).toContain('<span class="wc-ratio ">1.1× rate</span>');
  expect(summary({ ratio: 0.5, direction: "fell" })).toContain('<span class="wc-ratio good">0.5× rate</span>');
  expect(summary(null)).not.toContain("wc-ratio");
});

test("a recent period that nobody recorded shows no numbers, not a drop to zero", () => {
  const ran = (recent_recorded: boolean, runs: number) => {
    const html = renderToStaticMarkup(<ChangesSummary changes={partial<Changes>({
      source: "native-intervals", baseline_coverage: 1, recent_recorded, queries: [], workload: null,
      baseline: { start: "2026-11-21T06:00:00Z", end: "2026-11-21T07:00:00Z" },
      recent: { start: "2026-11-21T07:00:00Z", end: "2026-11-21T08:00:00Z" },
      baseline_total: { ...period(10), executions: 5 }, recent_total: { ...period(0), total_ms: 0, executions: runs },
    })} />);
    return [...html.matchAll(/<b>([^<]*)<\/b>/g)].slice(0, 2).map((match) => match[1]);
  };
  expect(ran(false, 0)).toEqual(["—", "—"]);
  expect(ran(true, 0)).toEqual(["0 ms", "0"]);
  expect(ran(false, 3)[1]).toBe("3");
});

test("the better plan is the one the server names", () => {
  const plan = fromRust<Plan>(samples[0]!.plan);
  const compared = (verdict: PlanDiff["verdict"]) => renderToStaticMarkup(
    <PlanViewerHostProvider i18n={i18n}>
      <PlanDiffViewer a={plan} b={plan} diff={partial<PlanDiff>({
        headlines: ["HEADLINE"], cost_a: 1, cost_b: 9, cost_ratio: 9, time_a_ms: 10, time_b_ms: 90, comparable: true, same_shape: true,
        changes: [], matches: [], only_a: [], only_b: [], warnings_added: [], warnings_removed: [], regions: [], scenarios: [], verdict,
      })} />
    </PlanViewerHostProvider>);
  expect(compared({ outcome: "same", by_time: true, factor: 1.1 })).toContain(`<span class="cmp-pill same">${t("ui.plan_compare.verdict.same")}</span>`);
  expect(compared({ outcome: "better", by_time: false, factor: 2 })).toContain(`<span class="cmp-pill better">${t("ui.plan_compare.verdict.cheaper", { ratio: "2.0×" })}</span>`);
  expect(compared(null)).toContain(`<span class="cmp-pill same">${t("ui.plan_compare.verdict.no_costs")}</span>`);
});
