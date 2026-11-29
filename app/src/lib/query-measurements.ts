import type { QueryStat } from "../gen/QueryStat";
import { executionWindowMeasurements } from "./providers/clickhouse/query-measurements";
import { bytes, duration } from "./format";
import { t } from "./i18n";

/** Table columns consume observed values. A missing sample sorts after every measured value, including zero. */
export const RESOURCE_MEASURES = ["cpu", "bytes_read", "memory", "p95"] as const;
export type ResourceMeasure = (typeof RESOURCE_MEASURES)[number];

export function isResourceMeasure(key: string): key is ResourceMeasure {
  return RESOURCE_MEASURES.some(metric => metric === key);
}

export function resourceValue(query: QueryStat, measure: ResourceMeasure): number | null {
  if (measure === "cpu") return query.cpu_time_ms;
  return executionWindowMeasurements(query)?.[measure] ?? null;
}

export function resourceLabel(measure: ResourceMeasure): string {
  return t(`ui.queries.measure.${measure}`);
}

export function formatResource(query: QueryStat, measure: ResourceMeasure): string {
  const value = resourceValue(query, measure);
  return measure === "cpu" || measure === "p95" ? duration(value) : bytes(value);
}

export function hasStorageEntries(query: QueryStat): boolean {
  return query.costs?.docdb?.rows_scanned != null;
}

export function readsPerRun(query: QueryStat): number | null {
  const reads = query.costs?.docdb?.rows_scanned ?? query.logical_reads;
  return reads != null && query.executions > 0 ? reads / query.executions : null;
}

export function hasExecutionWindow(query: QueryStat): boolean {
  return executionWindowMeasurements(query) != null;
}
