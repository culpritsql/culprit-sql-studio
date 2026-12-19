import { hostApi, type HostApi } from "./api";
import { t } from "./i18n";
import type { LoadedPlan, PlanSource } from "./plans";

export type Comparison = {
  a: LoadedPlan;
  b: LoadedPlan;
  nameA: string;
  nameB: string;
  sources: [PlanSource | null, PlanSource | null];
};

/** Display and export must use the same labels and the exact workload selection for each side. */
export function comparisonFor(a: LoadedPlan, b: LoadedPlan): Comparison {
  const distinguish = a.name === b.name;
  return {
    a, b,
    nameA: distinguish ? t("ui.plan_compare.plan_a") : a.name,
    nameB: distinguish ? t("ui.plan_compare.plan_b") : b.name,
    sources: [a.comparisonSource ?? null, b.comparisonSource ?? null],
  };
}

export async function comparePlans(
  { a, b, nameA, nameB, sources }: Comparison,
  signal: AbortSignal,
  connect: () => Promise<Pick<HostApi, "diffPlans">> = hostApi,
) {
  const client = await connect();
  signal.throwIfAborted();
  return client.diffPlans(a.plan, b.plan, nameA, nameB, sources, signal);
}
