import type { QueryStat } from "../lib/report-workload";
import { queryExecutionWindow, queryStorageEntries } from "./engine-registry";
import { bytes, duration } from "../lib/format";
import { t } from "../lib/i18n";

/** Table columns consume observed values. A missing sample sorts after every measured value, including zero. */
export const RESOURCE_MEASURES = ["cpu", "bytes_read", "memory", "p95"] as const;
export type ResourceMeasure = (typeof RESOURCE_MEASURES)[number];

export function isResourceMeasure(key: string): key is ResourceMeasure {
  return RESOURCE_MEASURES.some(metric => metric === key);
}

export function resourceValue(query: Pick<QueryStat, "costs" | "cpu_time_ms">, measure: ResourceMeasure): number | null {
  if (measure === "cpu") return query.cpu_time_ms;
  return queryExecutionWindow(query)?.[measure] ?? null;
}

export function resourceLabel(measure: ResourceMeasure): string {
  return t(`ui.queries.measure.${measure}`);
}

export function formatResource(query: QueryStat, measure: ResourceMeasure): string {
  const value = resourceValue(query, measure);
  return measure === "cpu" || measure === "p95" ? duration(value) : bytes(value);
}

export function hasStorageEntries(query: QueryStat): boolean {
  return queryStorageEntries(query) != null;
}

export function readsPerRun(query: Pick<QueryStat, "costs" | "executions" | "logical_reads">): number | null {
  const reads = queryStorageEntries(query) ?? query.logical_reads;
  return reads != null && query.executions > 0 ? reads / query.executions : null;
}

export function hasExecutionWindow(query: Pick<QueryStat, "costs">): boolean {
  return queryExecutionWindow(query) != null;
}
