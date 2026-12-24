import { expect, test } from "bun:test";
import { createElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { hasSparkline, planFlags, QueryTrend, Sparkline, workloadSeries, WorkloadTrend } from "../components/Trends";
import type { Timeline } from "../gen/Timeline";
import type { QueryStat, Workload } from "./report-workload";
import { partial } from "../test/fixtures";
import { duration } from "./format";

const timeline = partial<Timeline>({
  source: "scans",
  starts: ["2026-12-15T10:00:00Z", "2026-12-15T11:00:00Z", "2026-12-15T12:00:00Z", "2026-12-15T13:00:00Z"],
  end: "2026-12-15T14:00:00Z",
  time_ms: [100, 100, 100, 100],
  executions: [10, 10, 10, 10],
  unknown: null,
});

const query = (time_ms: (number | null)[], executions: (number | null)[], unknown?: boolean[]) =>
  partial<QueryStat>({ trend: { time_ms, executions, unknown } });

function flagsFor(plans: { id: string; first_seen: string | null }[], cache = false) {
  const workload = partial<Workload>({
    total_time_ms: 100,
    queries: [{ plans, plan_history: cache ? { kind: "cache" } : undefined, total_time_ms: 100, trend: { time_ms: [10, 20, 30, 40], executions: [1, 2, 3, 4] } }],
  });
  const chart = renderToStaticMarkup(createElement(QueryTrend, { timeline, query: workload.queries[0]! }));
  const labels = [...chart.matchAll(/class="tc-flag plan"[^>]*title="([^"]+)"/g)].map((match) => match[1]);
  return labels;
}

test("a query's chart flags only later plans across offsets, mixed precision and a single millisecond", () => {
  for (const later of ["2026-12-15T11:00:00.500Z", "2026-12-15T07:00:00.000000001-04:00"]) {
    const labels = flagsFor([
      { id: "later", first_seen: later },
      { id: "first", first_seen: "2026-12-15T11:00:00Z" },
      { id: "same", first_seen: "2026-12-15T12:00:00.000000+01:00" },
    ]);
    expect(labels).toEqual(["Plan later"]);
  }
});

test("undated and invalid plans cannot establish an earlier change and cache entries have no plan flags", () => {
  const plans = [
    { id: "dated", first_seen: "2026-12-15T11:00:00Z" },
    { id: "invalid", first_seen: "not a timestamp" },
    { id: "missing", first_seen: null },
  ];
  expect(flagsFor(plans)).toEqual([]);
  plans.push({ id: "later", first_seen: "2026-12-15T12:00:00Z" });
  expect(flagsFor(plans)).toEqual(["Plan later"]);
  expect(flagsFor(plans, true)).toEqual([]);
});

test("the workload chart flags the report's plan changes, each at its own time", () => {
  const picked: number[] = [];
  const flags = planFlags([
    { query: "q1", plan: "7", at: "2026-12-15T12:00:00.5+01:00", share: 0.4 },
    { query: "q2", plan: "9", at: "2026-12-15T11:30:00Z", share: 0.001 },
  ], (at) => picked.push(at));
  expect(flags.map(({ label, at }) => [label, new Date(at).toISOString()])).toEqual([
    ["Plan 7", "2026-12-15T11:00:00.500Z"],
    ["Plan 9", "2026-12-15T11:30:00.000Z"],
  ]);
  flags[1]!.onClick?.();
  expect(picked).toEqual([Date.parse("2026-12-15T11:30:00Z")]);
});

test("a sparkline needs three buckets where the query ran", () => {
  expect(hasSparkline(query([10, 20, 30, null], [1, 2, 3, null]), timeline)).toBe(true);
  expect(hasSparkline(query([10, 20, null, null], [1, 2, 0, null]), timeline)).toBe(false);
  expect(hasSparkline(partial<QueryStat>({ trend: null }), timeline)).toBe(false);
  expect(hasSparkline(query([10, 20, 30, 40], [1, 2, 3, 4]), null)).toBe(false);
});

test("a statement's buckets that the report calls unknown leave gaps", () => {
  const withUnknown = (...unknown: boolean[]) => query([10, 20, 30, 40], [1, 2, 3, 4], unknown);
  expect(hasSparkline(withUnknown(false, false, false, true), timeline)).toBe(true);
  expect(hasSparkline(withUnknown(false, true, false, true), timeline)).toBe(false);
  // The bucket with the slowest runs is no peak when it doesn't account for the statement.
  const drawn = (unknown: boolean[]) => renderToStaticMarkup(createElement(QueryTrend, { timeline, query: { ...query([10, 20, 30, 4000], [1, 1, 1, 1], unknown), plans: [] } }));
  expect(drawn([false, false, false, false])).toContain(duration(4000));
  expect(drawn([false, false, false, true])).not.toContain(duration(4000));
});

test("missing flags inside an explicit coverage vector leave gaps", () => {
  const truncated = { ...timeline, unknown: [false] };
  expect(hasSparkline(query([10, 20, 30, 40], [1, 2, 3, 4], [false]), timeline)).toBe(false);
  expect(workloadSeries(truncated).rate.slice(1)).toEqual([null, null, null]);
});

test("a missing or invalid measurement cannot supply a rate, a peak or a statement's average", () => {
  for (const invalid of [[], [null], [-1], [NaN], [Infinity]]) {
    for (const source of [{ ...timeline, time_ms: invalid }, { ...timeline, executions: invalid }]) {
      const { buckets, rate, peakIndex } = workloadSeries(source);
      expect(buckets[0]?.unknown).toBe(true);
      expect(rate[0]).toBeNull();
      expect(peakIndex).toBe(-1);
    }
    const averages = (first: (number | null)[]) => [...first, ...(first.length ? [] : [null]), 10, 10];
    expect(hasSparkline(query(averages(invalid), [1, 1, 1]), timeline)).toBe(false);
    expect(hasSparkline(query([10, 10, 10], averages(invalid)), timeline)).toBe(false);
  }
});

test("measured zeroes count toward the partial-start median, gaps and lower bounds do not", () => {
  const hours = (i: number) => new Date(Date.UTC(2026, 0, 1, i)).toISOString();
  const samples = (value: number | null): Timeline => ({
    ...timeline,
    starts: Array.from({ length: 10 }, (_, i) => hours(i)),
    end: hours(10),
    time_ms: [10, value, value, value, value, value, 100, 100, 100, 100],
    executions: [1, 0, 0, 0, 0, 0, 1, 1, 1, 1],
  });
  const zeroes = samples(0);
  expect(workloadSeries(zeroes).buckets[0]?.partial).toBeUndefined();
  expect(workloadSeries(samples(null)).buckets[0]?.partial).toBe(true);
  const lowerBounds = { ...zeroes, unknown: [false, true, true, true, true, true, false, false, false, false] };
  expect(workloadSeries(lowerBounds).buckets[0]?.partial).toBe(true);
});

test("the chart draws dashed lower bounds only where measured, and zero-time sparklines stay finite", () => {
  const source = { ...timeline, unknown: [false, true, true, false], time_ms: [100, 900, null, 200] };
  expect(workloadSeries(source).peakIndex).toBe(3);
  const chart = renderToStaticMarkup(createElement(WorkloadTrend, { timeline: source }));
  expect(chart.match(/class="trend-line partial"/g)).toHaveLength(1);
  const spark = renderToStaticMarkup(createElement(Sparkline, { timeline, query: query([0, 0, 0], [1, 1, 1]) }));
  expect(spark).toContain("<path");
  expect(spark).not.toMatch(/NaN|Infinity/);
});
