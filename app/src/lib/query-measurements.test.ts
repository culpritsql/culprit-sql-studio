import type { QueryStat } from "./report-workload";
import { expect, test } from "bun:test";
import { partial } from "../test/fixtures";
import { hasExecutionWindow, readsPerRun, resourceValue } from "../views/query-measurements";

test("a statement with CPU but no execution log exposes only its measured CPU", () => {
  const query = { cpu_time_ms: 0, costs: null, executions: 2, logical_reads: 10 };
  expect(resourceValue(query, "cpu")).toBe(0);
  expect(resourceValue(query, "memory")).toBeNull();
  expect(resourceValue(query, "p95")).toBeNull();
  expect(hasExecutionWindow(query)).toBe(false);
  expect(readsPerRun(query)).toBe(5);
});

test("an execution window preserves zero bytes and a missing latency percentile", () => {
  const query = partial<QueryStat>({ cpu_time_ms: null, costs: { clickhouse: { bytes_read: 0n, max_memory_bytes: 13n, p95_ms: null, examples: [] } } });
  expect(hasExecutionWindow(query)).toBe(true);
  expect(resourceValue(query, "bytes_read")).toBe(0);
  expect(resourceValue(query, "memory")).toBe(13);
  expect(resourceValue(query, "p95")).toBeNull();
  expect(resourceValue(query, "cpu")).toBeNull();
});

test("DocDB storage entries take precedence over logical reads, including zero", () => {
  const query = partial<QueryStat>({ costs: { docdb: { rows_scanned: 0 } }, executions: 2, logical_reads: 12 });
  expect(readsPerRun(query)).toBe(0);
  expect(readsPerRun({ ...query, executions: 0 })).toBeNull();
});
