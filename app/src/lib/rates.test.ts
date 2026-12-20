import { expect, test } from "bun:test";
import { figures, honest } from "./rates";
import type { QueryStat } from "./report-workload";
import type { Report } from "../gen/Report";
import { partial } from "../test/fixtures";

const q = { id: "new-upsert", executions: 3917, total_time_ms: 4000, mean_time_ms: 1 } as QueryStat;
const report = partial<Report>({
  snapshot: { workload: { queries: [q], windowed: false, window_hours: 1282 * 24, total_time_ms: 4000000, window_start: "2023-04-17T00:00:00Z" } },
  summary: { runs_said: [], over_scans: [{ query: q.id, share: 0.001, mean_ms: 1, counted: 825, runs: "at least 825 runs observed over 14 hours between scans", runs_per_day: null, over: null, totals: null, activity: { runs: 825, time_ms: 700, incomplete: true, over: "14 hours between scans" } }] },
});

test("rates: observed calls retain their period without inventing a daily rate, share or average", () => {
  const f = figures(report, q);
  if (f.runs !== 825 || f.perDay || !f.said?.includes("at least 825")) throw new Error("Observed calls were diluted into a lifetime daily rate");
  if (f.mean !== 1 || f.share !== 0.001) throw new Error("An incomplete interval supplied an average or workload share");
});

test("rates: repeated list lookups stay linear and replaced summaries invalidate their index", () => {
  // List rendering must inspect summary entries linearly across a report, including repeated sorting lookups.
  let reads = 0;
  const queries = Array.from({ length: 500 }, (_, i) => ({ ...q, id: `q${i}` }));
  const large = partial<Report>({
    snapshot: { workload: { ...report.snapshot.workload, queries } },
    summary: {
      runs_said: queries.map((q) => ({ query: q.id, runs: "10 runs" })),
      over_scans: queries.map((q) => ({ get query() { reads++; return q.id; }, share: 0.25, mean_ms: 2 })),
    },
  });
  for (let pass = 0; pass < 3; pass++) {
    for (const query of queries) {
      const value = figures(large, query);
      if (value.share !== 0.25 || value.mean !== 2 || value.said !== "10 runs") throw new Error("Indexed figures changed their evidence");
    }
  }
  if (reads > queries.length * 4) throw new Error("Summary lookups scale quadratically with the query list");
  large.summary.over_scans = [];
  large.summary.runs_said = [];
  if (figures(large, queries[0]!).share === 0.25 || figures(large, queries[0]!).said != null) throw new Error("Replaced summary arrays kept stale figures");
});

test("statement positions survive display sorting and replaced assessments invalidate the figures", () => {
  const other = { ...q, id: "another" };
  const sample = partial<Report>({
    snapshot: { workload: { queries: [q, other], window_hours: 6, total_time_ms: 10000 } },
    summary: { runs_said: [], over_scans: [], workload_assessment: {
      per_day: { time_ms: 800, runs: 300 },
      statements: [
        { share: 0.02, share_band: "medium", runs_per_day: 28 },
        { share: 0.56, share_band: "high", runs_per_day: 37 },
      ],
    } },
  });
  expect(honest(sample).perDay).toBe(true);
  expect([other, q].map(query => figures(sample, query).runs)).toEqual([37, 28]);
  expect(figures(sample, q)).toMatchObject({ share: 0.02, shareBand: "medium", perDay: true });
  sample.summary.runs_said = [{ query: q.id, runs: "Counted as observed" }];
  expect(figures(sample, q)).toMatchObject({ runs: q.executions, said: "Counted as observed", perDay: false });
  sample.summary.workload_assessment = { per_day: null, statements: [] };
  expect(figures(sample, other)).toMatchObject({ runs: other.executions, perDay: false, shareBand: null });
});

test("a long window alone cannot supply an unmeasured daily rate", () => {
  const sample = partial<Report>({
    snapshot: { workload: { queries: [q], window_hours: 240, total_time_ms: 8000 } },
    summary: { runs_said: [], over_scans: [], workload_assessment: {
      per_day: null,
      statements: [{ share: 0.5, share_band: "high", runs_per_day: null }],
    } },
  });
  expect(honest(sample).perDay).toBe(false);
  expect(figures(sample, q)).toMatchObject({ runs: q.executions, perDay: false, shareBand: "high" });
});

test("ambiguous IDs cannot attach history but keep their position-bound measurements", () => {
  const peer = { ...q, plan: null, mean_time_ms: 2 };
  for (const queries of [[q, peer], [peer, q]]) {
    const sample = partial<Report>({
      snapshot: { workload: { queries } },
      summary: { ...report.summary, runs_said: [{ query: q.id, runs: "unbound" }], workload_assessment: {
        statements: [{ share: 0.2, runs_per_day: 28 }, { share: 0.7, runs_per_day: 37 }],
      } },
    });
    expect(figures(sample, queries[0]!)).toMatchObject({ share: 0.2, runs: 28, activity: null, said: null });
    expect(figures(sample, queries[1]!)).toMatchObject({ share: 0.7, runs: 37, activity: null, said: null });
    sample.summary.over_scans = [];
    expect(figures(sample, queries[0]!).said).toBeNull();
    sample.snapshot.workload!.queries = [q];
    expect(figures(sample, q).said).toBe("unbound");
  }
});

test("repeated history entries cannot select first or last measurements", () => {
  const scan = report.summary.over_scans[0]!;
  const sample = partial<Report>({
    snapshot: { workload: { queries: [q] } },
    summary: {
      over_scans: [scan, { ...scan, mean_ms: 501 }],
      runs_said: [{ query: q.id, runs: "first" }, { query: q.id, runs: "last" }],
    },
  });
  expect(figures(sample, q)).toMatchObject({ mean: q.mean_time_ms, runs: q.executions, said: null, activity: null });
});
