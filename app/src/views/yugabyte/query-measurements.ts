import type { QueryStat } from "../../lib/report-workload";

export function storageWork(query: Pick<QueryStat, "costs">) {
  const native = query.costs?.native;
  return native?.engine === "yugabyte" ? native.facts : null;
}

export function measuredStorageEntries(query: Pick<QueryStat, "costs">): number | null {
  return storageWork(query)?.rows_scanned ?? null;
}
