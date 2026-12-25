import { nativeTextPreview } from "../../components/NativeObservationFields";
import type { DefinitionPayload } from "../../gen/DefinitionPayload";
import { whySqlIsMissing } from "../../lib/missing-sql";

/** The statement that was saved with a finding or an incident, or why it isn't here. */
export function ArchiveSql({ sql }: { sql: DefinitionPayload }) {
  if (sql.state === "available") return <pre>{nativeTextPreview(sql.text, 2000)}{sql.cut_by_source && "…"}</pre>;
  return <p className="muted">{whySqlIsMissing(sql.reason)}</p>;
}
