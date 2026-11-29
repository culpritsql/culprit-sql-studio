import type { DatabaseIdentity } from "../gen/DatabaseIdentity";
import type { QueryStat } from "../gen/QueryStat";
import { ClickHouseQueryWork } from "./ClickHouseExecutions";
import { DocdbWork } from "./DocdbWork";

export function QueryWorkEvidence({ query, target }: { query: QueryStat; target: DatabaseIdentity | null | undefined }) {
  const costs = query.costs;
  if (!costs) return null;
  return <>
    {costs.clickhouse && <ClickHouseQueryWork resources={costs.clickhouse} executions={query.executions} target={target ?? null} />}
    {costs.docdb && <DocdbWork metrics={costs.docdb} basis="workload" runs={query.executions} />}
  </>;
}
