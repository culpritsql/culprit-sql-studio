import type { Finding } from "../gen/Finding";
import { ago } from "./format";
import { t } from "./i18n";

type Stopped = Pick<Finding, "last_seen" | "facts">;

/** When an inactive finding's statements last ran, for its row in a list. When all we know is that they haven't run
 * since Culprit's first scan, they may have stopped long before it, so that scan isn't when they last ran. */
export function lastRan({ last_seen, facts }: Stopped): string {
  return facts?.last_seen_by_first_scan
    ? t("ui.overview.not_run_since_first_scan", { ago: ago(last_seen) })
    : t("ui.overview.last_ran", { ago: ago(last_seen) });
}

/** The same for the finding's own page, with what it means for the deploy that may have changed them. */
export function stoppedRunning({ last_seen, facts }: Stopped): { when: string; meaning: string } {
  if (last_seen && facts?.last_seen_by_first_scan) {
    return {
      when: t("ui.finding_detail.not_run_since_first_scan", { ago: ago(last_seen) }),
      meaning: t("ui.finding_detail.not_run_since_first_scan_detail"),
    };
  }
  return {
    when: last_seen ? t("ui.finding_detail.last_ran", { ago: ago(last_seen) }) : t("ui.finding_detail.stopped"),
    meaning: t("ui.finding_detail.stopped_detail"),
  };
}
