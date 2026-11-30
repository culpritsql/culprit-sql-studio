import type { DatabaseIdentity } from "../gen/DatabaseIdentity";
import type { QueryStat } from "../gen/QueryStat";
import { NativeQueryWork } from "../views/engine-registry";

export function QueryWorkEvidence({ query, target }: { query: QueryStat; target: DatabaseIdentity | null | undefined }) {
  if (!query.costs) return null;
  return <NativeQueryWork query={query} target={target ?? null} />;
}
