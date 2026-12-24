import type { QueryStat } from "../../lib/report-workload";

export function queryResources(query: Pick<QueryStat, "costs">) {
  const native = query.costs?.native;
  return native?.engine === "clickhouse" ? native.facts : null;
}

export function executionWindowMeasurements(query: Pick<QueryStat, "costs">) {
  const window = queryResources(query);
  if (!window) return null;
  return {
    bytes_read: Number(window.bytes_read),
    memory: Number(window.max_memory_bytes),
    p95: window.p95_ms,
  };
}
