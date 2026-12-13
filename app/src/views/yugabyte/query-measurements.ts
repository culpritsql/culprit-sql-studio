import type { QueryStat } from "../../lib/report-workload";

export function measuredStorageEntries(query: Pick<QueryStat, "costs">): number | null {
  return query.costs?.docdb?.rows_scanned ?? null;
}
