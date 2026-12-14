import type { Report } from "../gen/Report";
import type { QueryStat } from "./report-workload";

export type IndexUse = { query: QueryStat; ops: string[] };

/** The catalog owns each component. Dots, quoting characters and case can all be part of a name. */
export function indexKey(schema: string, table: string, index: string): string {
  return JSON.stringify([schema, table, index]);
}

/** Keep the order and operators recorded by the analysis that admitted these queries. */
export function indexUsage(report: Report): Map<string, IndexUse[]> {
  const out = new Map<string, IndexUse[]>();
  const uses = report.summary?.index_usage;
  if (!uses?.length) return out;
  // Even a peer without a retained plan makes a repeated id ambiguous.
  const byId = new Map<string, QueryStat | null>();
  for (const query of report.snapshot.workload?.queries ?? []) {
    if (!query.id.trim()) continue;
    byId.set(query.id, byId.has(query.id) ? null : query);
  }
  for (const entry of uses) {
    const query = byId.get(entry.query_id);
    if (!query) continue;
    const key = indexKey(entry.schema, entry.table, entry.index);
    const list = out.get(key) ?? [];
    list.push({ query, ops: entry.ops });
    out.set(key, list);
  }
  return out;
}

export function plannedQueryCount(report: Report): number {
  return (report.snapshot.workload?.queries ?? []).filter((q) => q.plan).length;
}
