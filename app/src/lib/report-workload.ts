import type { Report } from "../gen/Report";

/** Desktop reports retain the native observations selected by the snapshot owner. */
export type Workload = NonNullable<Report["snapshot"]["workload"]>;
export type QueryStat = Workload["queries"][number];
export type PlanVariant = QueryStat["plans"][number];

/** Resolve ID-only links against every captured row, before filtering by plans, search or rank. */
export function queryLookup<Q extends Pick<QueryStat, "id">>(queries: readonly Q[] | undefined) {
  const rows = new Map<string, Q | undefined>();
  for (const query of queries ?? []) {
    if (!query.id.trim()) continue;
    // Keep an ambiguous entry present so a third copy cannot become unique again.
    rows.set(query.id, rows.has(query.id) ? undefined : query);
  }
  return (id: string | null | undefined) => id == null ? undefined : rows.get(id);
}
