import type { Capability } from "../../../gen/Capability";
import { t } from "../../i18n";

export function workloadReadNote(capability: Capability): string | undefined {
  if (capability === "statement-stats") return t("ui.workload_unlock.reads_only.pg_stat_statements");
  return undefined;
}
