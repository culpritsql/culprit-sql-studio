import type { IndexAdvice } from "../gen/IndexAdvice";
import { bytes, percent } from "./format";
import { t } from "./i18n";

/** What the indexes to add are worth together. The backend counts a query once, however many of them it needs. */
export function addedWorth({ candidates, totals }: Pick<IndexAdvice, "candidates" | "totals">): string {
  if (candidates.length === 0) return t("ui.index_advisor.tile.nothing_missing");
  return totals.needed_share
    ? t("ui.index_advisor.tile.needed_by", { share: percent(totals.needed_share) })
    : t("ui.index_advisor.tile.from_plans");
}

/** What the indexes to clean up free. An index without a known size makes the sum a minimum. */
export function freedSize({ cleanups, totals }: Pick<IndexAdvice, "cleanups" | "totals">): string {
  if (cleanups.length === 0) return t("ui.index_advisor.tile.nothing_idle");
  if (totals.freed_bytes == null) return t("ui.index_advisor.tile.size_unknown");
  const size = bytes(totals.freed_bytes);
  return totals.freed_at_least ? t("ui.index_advisor.tile.frees_at_least", { size }) : t("ui.index_advisor.tile.frees", { size });
}
