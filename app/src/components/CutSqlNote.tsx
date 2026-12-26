import { t } from "../lib/i18n";

/** Goes under a text that ends early. The ellipsis at its end can also stand for a hidden value. */
export function CutSqlNote({ isCut }: { isCut: boolean | undefined }) {
  return isCut ? <p className="muted">{t("ui.sql_is_cut")}</p> : null;
}
