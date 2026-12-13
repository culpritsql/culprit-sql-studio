import type { Capability } from "../../../gen/Capability";
import { t } from "../../i18n";

export function workloadReadNote(capability: Capability): string | undefined {
  if (capability === "performance-schema") return t("ui.workload_unlock.reads_only.performance_schema");
  if (capability === "slow-log") return t("ui.workload_unlock.reads_only.slow_log");
  return undefined;
}
