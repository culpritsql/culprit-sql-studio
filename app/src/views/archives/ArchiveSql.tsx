import { nativeTextPreview } from "../../components/NativeObservationFields";
import type { DefinitionPayload } from "../../gen/DefinitionPayload";
import type { PayloadUnavailable } from "../../gen/PayloadUnavailable";
import { t } from "../../lib/i18n";

const WHY_MISSING: Partial<Record<PayloadUnavailable, string>> = {
  "kept-in-original": "evidence.cli.page_holders.sql_in_original",
  "not-in-time": "evidence.cli.page_holders.sql_not_in_time",
  "being-changed": "evidence.cli.page_holders.sql_being_changed",
};

/** The statement that was saved with a finding or an incident, or why it isn't here. */
export function ArchiveSql({ sql }: { sql: DefinitionPayload }) {
  if (sql.state === "available") return <pre>{nativeTextPreview(sql.text, 2000)}</pre>;
  const why = WHY_MISSING[sql.reason];
  return <p className="muted">{why ? t(why) : t("ui.archives.sql_unknown")}</p>;
}
