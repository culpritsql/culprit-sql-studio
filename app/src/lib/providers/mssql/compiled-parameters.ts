import type { QueryStat } from "../../../gen/QueryStat";

/** Use recorded values from the requested plan only. Display properties may be truncated. */
export function compiledParameters(query: QueryStat, observed?: QueryStat["plans"][number]): string | null {
  const captured = query.plan?.facts.compiled_parameters;
  if (observed) return observed.compiled ?? (query.plan_id === observed.id ? captured ?? null : null);
  if (captured) return captured;
  const selected = query.plan_id == null && query.plans.length === 1
    ? query.plans[0]
    : query.plans.find((plan) => plan.id === query.plan_id);
  return selected?.compiled ?? null;
}
