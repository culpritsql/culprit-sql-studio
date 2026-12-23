import type { QueryStat } from "../lib/report-workload";
import { type EngineAdapters, firstAvailable } from "../lib/engine-adapters";
import * as sources from "./query-readers";
import { bytes, count, decimal, duration } from "../lib/format";
import type { Figures } from "../lib/rates";
import { t } from "../lib/i18n";

type QueryCosts = Pick<QueryStat, "costs">;
type QueryExecutionWindow = { bytes_read: number; memory: number; p95: number | null };
type QueryReader = {
  executionWindowMeasurements?: (query: QueryCosts) => QueryExecutionWindow | null;
  measuredStorageEntries?: (query: QueryCosts) => number | null;
};

const readers: EngineAdapters<QueryReader> = sources;

// Query measurements follow the recorded costs, regardless of the current connection.
function queryExecutionWindow(query: QueryCosts): QueryExecutionWindow | null {
  return firstAvailable(readers, (reader) => reader.executionWindowMeasurements?.(query));
}

function queryStorageEntries(query: QueryCosts): number | null {
  return firstAvailable(readers, (reader) => reader.measuredStorageEntries?.(query));
}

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

/** The storage entries of an average run where the engine counts those, otherwise its reads as the report states them. */
export function readsPerRun(query: Pick<QueryStat, "costs" | "executions">, stated: Pick<Figures, "readsPerRun">): number | null {
  const entries = queryStorageEntries(query);
  if (entries == null) return stated.readsPerRun;
  return query.executions > 0 ? entries / query.executions : null;
}

/**
 * Runs as the Queries table shows them: whole from ten up, one decimal below and never a trailing ".0"; "≥ " where
 * the interval lost entries, so the count is a floor.
 */
export function runsFigure(f: Pick<Figures, "runs" | "activity">): string {
  const value = f.runs >= 10 ? count(Math.round(f.runs)) : decimal(f.runs, 1, { omitZeroFraction: true });
  return f.activity?.incomplete ? `≥ ${value}` : value;
}

/**
 * Why a row's runs are not in its column's unit (runs a day where `perDayColumn`, else runs over the window), for
 * the mark beside them: a burst, the latest interval only, a daily rate under a total. Null when they are.
 */
export function runsNote(f: Pick<Figures, "runs" | "perDay" | "said" | "activity">, perDayColumn: boolean): string | null {
  const args = { n: f.runs, runs: runsFigure(f) };
  if (f.activity) return f.said ?? t("ui.queries.runs_note.interval", args);
  if (f.said != null) return perDayColumn ? f.said : null;
  if (f.perDay === perDayColumn) return null;
  return f.perDay ? t("ui.queries.runs_note.per_day", args) : t("ui.queries.runs_note.total", args);
}
