import type { IndexNote } from "../gen/IndexNote";
import type { IndexStat } from "../gen/IndexStat";
import type { PlanIndexUse } from "../gen/PlanIndexUse";
import type { QueryStat } from "./report-workload";

type CatalogIndex = Pick<IndexStat, "schema" | "table" | "name">;
type RecordedIndex = Pick<PlanIndexUse, "schema" | "table" | "index">;
type QueryReference = Pick<QueryStat, "id" | "text">;
type IndexUse = { query: QueryReference; ops: readonly string[] };
type IndexLookup<T> = (index: CatalogIndex) => readonly T[];

// Only this join sees keys. Callers supply the original catalog components, including dots and quotes.
function byIndex<Row extends RecordedIndex, T>(rows: readonly Row[], project: (row: Row) => T | undefined): IndexLookup<T> {
  const key = (schema: string, table: string, index: string) => JSON.stringify([schema, table, index]);
  const groups = new Map<string, T[]>();
  for (const row of rows) {
    const value = project(row);
    if (value === undefined) continue;
    const id = key(row.schema, row.table, row.index);
    const group = groups.get(id);
    if (group) group.push(value);
    else groups.set(id, [value]);
  }
  return (index) => groups.get(key(index.schema, index.table, index.name)) ?? [];
}

export function indexNotes(notes: readonly IndexNote[]): IndexLookup<IndexNote> {
  return byIndex(notes, (note) => note);
}

/** Only recorded uses can link an index to a query. Preserve their order and operators. */
export function indexUsage(uses: readonly PlanIndexUse[] | undefined, queries: readonly QueryReference[] | undefined): IndexLookup<IndexUse> {
  if (!uses?.length || !queries?.length) return () => [];
  // Even a peer without a retained plan makes a repeated id ambiguous.
  const byId = new Map<string, QueryReference | null>();
  for (const query of queries) {
    if (!query.id.trim()) continue;
    byId.set(query.id, byId.has(query.id) ? null : query);
  }
  return byIndex(uses, (entry) => {
    const query = byId.get(entry.query_id);
    return query ? { query, ops: entry.ops } : undefined;
  });
}
