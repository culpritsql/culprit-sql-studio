import type { CapturedEditorQuery } from "../gen/CapturedEditorQuery";
import type { Engine } from "../gen/Engine";
import type { Finding } from "../gen/Finding";
import type { QueryStat } from "../gen/QueryStat";
import { admitEngine } from "./engines";
import { t } from "./i18n";

/** Only captured facts cross the editor boundary. SQL interpretation belongs to the admitted grammar. */
export function capturedEditorInput(engine: Engine, query: QueryStat | string) {
  if (!admitEngine(engine)) return null;
  if (typeof query === "string") return { engine, text: query, parameters: null, compiled: null };
  const compiled =
    query.plan?.facts.compiled_parameters ??
    query.plans.find((p) => p.compiled)?.compiled ??
    query.plan?.props?.Parameters ??
    null;
  return { engine, text: query.text, parameters: query.parameters, compiled };
}

export function editorDraft(prepared: CapturedEditorQuery, compiled: string | null): string {
  const note = prepared.substituted && compiled
    ? t("ui.editor_sql.compiled_values", { compiled })
    : prepared.parameters
      ? t("ui.editor_sql.parameters", { parameters: prepared.parameters })
      : prepared.placeholders > 0
        ? t("ui.editor_sql.placeholders")
        : null;
  // A captured parameter can contain newlines. Keep all of the note inside one SQL comment.
  return note ? "-- " + note.replace(/[\r\n\u2028\u2029]+/g, " ") + "\n" + prepared.body : prepared.body;
}

function lineSpanFromOffset(docText: string, startOffset: number): [number, number] | null {
  const lineEndRaw = docText.indexOf("\n", startOffset);
  const lineEnd = lineEndRaw === -1 ? docText.length : lineEndRaw;
  const lineSlice = docText.slice(startOffset, lineEnd);
  const trimmedEnd = startOffset + lineSlice.trimEnd().length;
  return trimmedEnd > startOffset ? [startOffset, trimmedEnd] : null;
}

/** Rust supplied a UTF-16 range including the terminator. Only use it on the text that was linted. */
export function locateStatementSpan(docText: string, f: { facts?: Finding["facts"] }, lintedText: string): [number, number] | null {
  const statement = f.facts?.statement;
  if (docText !== lintedText || !statement || statement.start < 0 || statement.end <= statement.start
    || statement.end > docText.length || docText.slice(statement.start, statement.end) !== statement.sql) return null;
  return [statement.start, statement.end];
}

/** The diagnostic highlights the first line; edits use the complete owned statement range. */
export function locateFindingSpan(docText: string, f: { facts?: Finding["facts"] }, lintedText: string): [number, number] | null {
  const span = locateStatementSpan(docText, f, lintedText);
  return span ? lineSpanFromOffset(docText, span[0]) : null;
}
