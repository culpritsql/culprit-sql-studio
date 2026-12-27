import { CutSqlNote } from "../../components/CutSqlNote";
import { nativeTextPreview } from "../../components/NativeObservationFields";
import type { DefinitionPayload } from "../../gen/DefinitionPayload";
import { whySqlIsMissing } from "../../lib/missing-sql";

/** The statement that was saved with a finding or an incident, or why it isn't here. */
export function ArchiveSql({ sql }: { sql: DefinitionPayload }) {
  if (sql.state === "available") {
    const shown = nativeTextPreview(sql.text, 2000);
    return <><pre>{shown}{sql.is_cut && !shown.endsWith("…") && "…"}</pre><CutSqlNote isCut={sql.is_cut} /></>;
  }
  return <p className="muted">{whySqlIsMissing(sql.reason)}</p>;
}
