import type { Report } from "../gen/Report";

/** Desktop reports retain the native observations selected by the snapshot owner. */
export type Workload = NonNullable<Report["snapshot"]["workload"]>;
export type QueryStat = Workload["queries"][number];
export type PlanVariant = QueryStat["plans"][number];

/** Resolve ID-only links against every captured row, before filtering by plans, search or rank. */
export function queryLookup<Q extends Pick<QueryStat, "id">>(queries: readonly Q[] | undefined) {
  return uniqueByQueryId(queries, (q) => q.id);
}

/** A query can own at most one row in each ID-linked summary. */
export function uniqueByQueryId<Row>(rows: readonly Row[] | undefined, idOf: (row: Row) => string) {
  const byId = new Map<string, Row | undefined>();
  for (const row of rows ?? []) {
    const id = idOf(row);
    if (!id.trim()) continue;
    // Keep an ambiguous entry present so a third copy cannot become unique again.
    byId.set(id, byId.has(id) ? undefined : row);
  }
  return (id: string | null | undefined) => id == null ? undefined : byId.get(id);
}
