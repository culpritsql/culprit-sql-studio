// Whether something got slower is decided once, in Rust. Each view below gets a verdict its own numbers contradict:
// a view that decides again shows the numbers' answer and fails here.
import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import { ChangesSummary } from "../components/WhatChanged";
import type { QueryChange } from "../gen/QueryChange";
import type { WarehouseWindowComparison } from "../gen/WarehouseWindowComparison";
import { t } from "../lib/i18n";
import type { Changes } from "../lib/report-events";
import { SlowerQueries } from "../views/archives/ArchiveWindowCompare";
import { partial } from "./fixtures";
import { windowComparisonCase } from "./warehouse-windows";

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

test("windows the server did not compare never read as no slower queries", () => {
  const html = renderToStaticMarkup(<SlowerQueries comparison={comparison(null, ["REASON"])} />);
  expect(html).toContain("REASON");
  expect(html).not.toContain(t("ui.archives.window_compare.slower_count", { slower: 0 }));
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
