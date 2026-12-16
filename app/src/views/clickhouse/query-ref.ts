import { t } from "../../lib/i18n";

/** A ClickHouse query by its id's first characters, for one-line labels; show the whole id where there is room. */
export function queryRef(id: string): string {
  return t("ui.common.query_id", { id: id.slice(0, 8) });
}
