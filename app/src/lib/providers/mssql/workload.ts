import type { Capability } from "../../../gen/Capability";
import { t } from "../../i18n";

export function workloadReadNote(capability: Capability): string | undefined {
  if (capability === "query-store") return t("ui.workload_unlock.reads_only.query_store");
  if (capability === "plan-cache") return t("ui.workload_unlock.reads_only.plan_cache");
  return undefined;
}
