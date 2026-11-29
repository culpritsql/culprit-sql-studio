import { expect, test } from "bun:test";
import type { QueryStat } from "../gen/QueryStat";
import { hasExecutionWindow, readsPerRun, resourceValue } from "./query-measurements";

test("a statement with CPU but no execution log exposes only its measured CPU", () => {
  const query = { cpu_time_ms: 0, costs: null, executions: 2, logical_reads: 10 } as QueryStat;
  expect(resourceValue(query, "cpu")).toBe(0);
  expect(resourceValue(query, "memory")).toBeNull();
  expect(resourceValue(query, "p95")).toBeNull();
  expect(hasExecutionWindow(query)).toBe(false);
  expect(readsPerRun(query)).toBe(5);
});

test("an execution window preserves zero bytes and a missing latency percentile", () => {
  const query = { cpu_time_ms: null, costs: { clickhouse: { bytes_read: 0n, max_memory_bytes: 13n, p95_ms: null, examples: [] } } } as QueryStat;
  expect(hasExecutionWindow(query)).toBe(true);
  expect(resourceValue(query, "bytes_read")).toBe(0);
  expect(resourceValue(query, "memory")).toBe(13);
  expect(resourceValue(query, "p95")).toBeNull();
  expect(resourceValue(query, "cpu")).toBeNull();
});
