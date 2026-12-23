import type { QueryStat } from "./report-workload";
import { expect, test } from "bun:test";
import { partial } from "../test/fixtures";
import { readsPerRun, resourceValue, runsFigure, runsNote } from "../views/query-measurements";
import type { Figures } from "./rates";
import type { StatementActivity } from "../gen/StatementActivity";

test("a statement with CPU but no execution log exposes only its measured CPU", () => {
  const query = { cpu_time_ms: 0, costs: null, executions: 2 };
  expect(resourceValue(query, "cpu")).toBe(0);
  expect(resourceValue(query, "memory")).toBeNull();
  expect(resourceValue(query, "p95")).toBeNull();
  expect(readsPerRun(query, { readsPerRun: 5 })).toBe(5);
  expect(readsPerRun(query, { readsPerRun: null })).toBeNull();
});

test("an execution window preserves zero bytes and a missing latency percentile", () => {
  const query = partial<QueryStat>({ cpu_time_ms: null, costs: { native: { engine: "clickhouse", facts: { bytes_read: 0n, max_memory_bytes: 13n, p95_ms: null, examples: [] } } } });
  expect(resourceValue(query, "bytes_read")).toBe(0);
  expect(resourceValue(query, "memory")).toBe(13);
  expect(resourceValue(query, "p95")).toBeNull();
  expect(resourceValue(query, "cpu")).toBeNull();
});

test("DocDB storage entries take precedence over logical reads, including zero", () => {
  const query = partial<QueryStat>({ costs: { native: { engine: "yugabyte", facts: { rows_scanned: 0 } } }, executions: 2 });
  expect(readsPerRun(query, { readsPerRun: 6 })).toBe(0);
  expect(readsPerRun({ ...query, executions: 0 }, { readsPerRun: 6 })).toBeNull();
});

const runs = (f: Partial<Figures>): Pick<Figures, "runs" | "perDay" | "said" | "activity"> =>
  ({ runs: 0, perDay: true, said: null, activity: null, ...f });

test("runs read without a trailing .0, whole from ten up, and as a floor where entries were lost", () => {
  expect(runsFigure(runs({ runs: 88 }))).toBe("88");
  expect(runsFigure(runs({ runs: 12.6 }))).toBe("13");
  expect(runsFigure(runs({ runs: 3 }))).toBe("3");
  expect(runsFigure(runs({ runs: 2.5 }))).toBe("2.5");
  expect(runsFigure(runs({ runs: 4, activity: partial<StatementActivity>({ incomplete: true }) }))).toBe("≥ 4");
});

test("a row's runs carry a note only where they are not in the column's unit", () => {
  expect(runsNote(runs({ runs: 88 }), true)).toBeNull();
  expect(runsNote(runs({ runs: 40, perDay: false }), false)).toBeNull();
  expect(runsNote(runs({ runs: 750, perDay: false, said: "750 runs on Oct 11" }), true)).toBe("750 runs on Oct 11");
  expect(runsNote(runs({ runs: 750, perDay: false, said: "750 runs on Oct 11" }), false)).toBeNull();
  expect(runsNote(runs({ runs: 40, perDay: false }), true)).toContain("40");
  expect(runsNote(runs({ runs: 4, perDay: false, activity: partial<StatementActivity>({ incomplete: false }) }), false)).toContain("latest interval");
});
