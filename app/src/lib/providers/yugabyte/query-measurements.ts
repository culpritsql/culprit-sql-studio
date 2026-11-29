import type { QueryStat } from "../../../gen/QueryStat";

export function measuredStorageEntries(query: Pick<QueryStat, "costs">): number | null {
  return query.costs?.docdb?.rows_scanned ?? null;
}
