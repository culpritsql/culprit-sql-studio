import { nativeTextPreview } from "../../components/NativeObservationFields";
import type { DefinitionPayload } from "../../gen/DefinitionPayload";
import { t } from "../../lib/i18n";

/** The statement that was saved with a finding or an incident, or why it isn't here. */
export function ArchiveSql({ sql }: { sql: DefinitionPayload }) {
  if (sql.state === "available") return <pre>{nativeTextPreview(sql.text, 2000)}</pre>;
  return <p className="muted">{t(sql.reason === "kept-in-original" ? "evidence.cli.page_holders.sql_in_original" : "ui.archives.sql_unknown")}</p>;
}
