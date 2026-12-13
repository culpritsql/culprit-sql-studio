import type { QueryStat } from "../../lib/report-workload";

export function executionWindowMeasurements(query: Pick<QueryStat, "costs">) {
  const window = query.costs?.clickhouse;
  if (!window) return null;
  return {
    bytes_read: Number(window.bytes_read),
    memory: Number(window.max_memory_bytes),
    p95: window.p95_ms,
  };
}
