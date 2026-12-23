import { expect, test } from "bun:test";
import { figures, honest } from "./rates";
import type { QueryStat } from "./report-workload";
import type { Report } from "../gen/Report";
import type { StatementAssessment } from "../gen/StatementAssessment";
import type { StatementCost } from "../gen/StatementCost";
import { partial } from "../test/fixtures";

const q = { id: "new-upsert", executions: 3917, total_time_ms: 4000, mean_time_ms: 1, rows: 10, logical_reads: 20 } as QueryStat;

/** What the report says of one statement: numbers its totals don't give, so a figure worked out here would show. */
function assessed(cost: Partial<StatementCost>, rest: Partial<StatementAssessment> = {}): StatementAssessment {
  return {
    share_band: "medium", runs_in_words: false, signals: [], lead: null, ...rest,
    cost: {
      share: 0.02, runs: "about 28 runs a day", runs_per_day: 28, counted: 168, mean_ms: 7, cpu_ms_per_run: 3,
      rows_per_run: 5, reads_per_run: 6, over: null, totals: null, ...cost,
    },
  };
}
const report = (queries: QueryStat[], statements: StatementAssessment[], per_day: { time_ms: number; runs: number } | null = null) =>
  partial<Report>({ snapshot: { workload: { queries, window_hours: 240, total_time_ms: 8000 } }, summary: { workload_assessment: { per_day, statements } } });

test("every figure of a statement is the one the report states", () => {
  const over = "89 hours of Culprit's scans";
  expect(figures(report([q], [assessed({ over, totals: "about 214 runs a day" })]), q)).toEqual({
    share: 0.02, shareBand: "medium", runs: 28, perDay: true, said: null, mean: 7, rowsPerRun: 5, readsPerRun: 6,
    over, totals: "about 214 runs a day", activity: null,
  });
  expect(figures(report([q], [assessed({ rows_per_run: null, reads_per_run: null })]), q))
    .toMatchObject({ rowsPerRun: null, readsPerRun: null });
});

test("observed calls retain their period without inventing a daily rate", () => {
  const activity = { runs: 825, time_ms: 700, incomplete: true, over: "14 hours between scans" };
  const runs = "at least 825 runs observed over 14 hours between scans";
  const statement = assessed({ runs, runs_per_day: null, counted: 825, activity }, { runs_in_words: true });
  expect(figures(report([q], [statement]), q)).toMatchObject({ runs: 825, perDay: false, said: runs, activity });
});

test("runs that a rate would misstate are counted and said in words", () => {
  const statement = assessed({ runs: "3 runs over 6 days", runs_per_day: 0.5, counted: 3 }, { runs_in_words: true });
  expect(figures(report([q], [statement]), q)).toMatchObject({ runs: 3, perDay: false, said: "3 runs over 6 days" });
});

test("a window too short for a rate shows the count, and only the report can call the figures daily", () => {
  const short = report([q], [assessed({ runs_per_day: null })]);
  expect(honest(short).perDay).toBe(false);
  expect(figures(short, q)).toMatchObject({ runs: 168, perDay: false, said: null });
  expect(honest(report([q], [assessed({})], { time_ms: 800, runs: 300 })).perDay).toBe(true);
});

test("a statement keeps its own figures when it shares an id, and after sorting", () => {
  const peer = { ...q, plan: null, mean_time_ms: 2 };
  for (const queries of [[q, peer], [peer, q]]) {
    const sample = report(queries, [assessed({ share: 0.2 }), assessed({ share: 0.7 })]);
    expect(queries.toReversed().map((query) => figures(sample, query).share)).toEqual([0.7, 0.2]);
  }
});

test("a statement of another report has no figures here", () => {
  expect(() => figures(report([q], [assessed({})]), { ...q })).toThrow();
});
