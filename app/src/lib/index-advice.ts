import type { AdviceList } from "../gen/AdviceList";
import type { IndexAdvice } from "../gen/IndexAdvice";
import { bytes, percent } from "./format";
import { t } from "./i18n";

/** Why this scan couldn't judge a list. An empty list without a reason means that all is well. */
function unjudged({ unjudged }: Pick<IndexAdvice, "unjudged">, list: AdviceList): string | undefined {
  return unjudged.find((entry) => entry.list === list)?.why;
}

/** What the indexes to add are worth together. The backend counts a query once, however many of them it needs. */
export function addedWorth(advice: Pick<IndexAdvice, "candidates" | "totals" | "unjudged">): string {
  const { candidates, totals } = advice;
  if (candidates.length === 0) return unjudged(advice, "candidates") ?? t("ui.index_advisor.tile.nothing_missing");
  return totals.needed_share
    ? t("ui.index_advisor.tile.needed_by", { share: percent(totals.needed_share) })
    : t("ui.index_advisor.tile.from_plans");
}

/** What the indexes to clean up free. An index without a known size makes the sum a minimum. */
export function freedSize(advice: Pick<IndexAdvice, "cleanups" | "totals" | "unjudged">): string {
  const { cleanups, totals } = advice;
  if (cleanups.length === 0) return unjudged(advice, "cleanups") ?? t("ui.index_advisor.tile.nothing_idle");
  if (totals.freed_bytes == null) return t("ui.index_advisor.tile.size_unknown");
  const size = bytes(totals.freed_bytes);
  return totals.freed_at_least ? t("ui.index_advisor.tile.frees_at_least", { size }) : t("ui.index_advisor.tile.frees", { size });
}

/** What the tables to look at have in common. */
export function tablesShape(advice: Pick<IndexAdvice, "tables" | "unjudged">): string {
  if (advice.tables.length > 0) return t("ui.index_advisor.tile.shape_costs");
  return unjudged(advice, "tables") ?? t("ui.index_advisor.tile.all_in_shape");
}
