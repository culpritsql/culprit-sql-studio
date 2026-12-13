import type { QueryStat } from "./report-workload";
import type { Engine } from "../gen/Engine";
import { admitEngine, engineFacts } from "./engines";
import type { Finding } from "../gen/Finding";
import { t } from "./i18n";

function stripCommentsAndStrings(sql: string): string {
  return sql.replace(/--.*$/gm, " ").replace(/\/\*[\s\S]*?\*\//g, " ").replace(/'(?:''|\\'|[^'])*'/g, "''");
}

const MAX_EDITABLE_PLACEHOLDERS = 10;

/** Split off a leading SQL Server parameter declaration prefix (`(@P1 int, @P2 nvarchar(4000)) SELECT ...`). */
export function splitLeadingParameterList(text: string): { parameters: string | null; body: string } {
  const trimmed = text.trimStart();
  if (!/^\(\s*@/.test(trimmed)) return { parameters: null, body: text };
  let depth = 0;
  let inSingle = false;
  for (let i = 0; i < trimmed.length; i++) {
    const ch = trimmed[i]!;
    if (ch === "'") inSingle = !inSingle;
    else if (!inSingle) {
      if (ch === "(") depth += 1;
      else if (ch === ")") {
        depth -= 1;
        if (depth === 0) {
          const params = trimmed.slice(1, i).trim();
          const rest = trimmed.slice(i + 1).trimStart();
          if (params && rest) return { parameters: params, body: rest };
          break;
        }
      }
    }
  }
  return { parameters: null, body: text };
}

/** Count unbound workload placeholders (`@par0`, `@P1`, `$1`, `?`) outside string literals and comments. */
export function countPlaceholders(text: string): number {
  const { body } = splitLeadingParameterList(text);
  const stripped = stripCommentsAndStrings(body);
  const named = new Set<string>();
  for (const m of stripped.matchAll(/(?:\$\d+|@(?:par|p|P)\d+)\b/g)) {
    named.add(m[0].toLowerCase());
  }
  const qMarks = [...stripped.matchAll(/(?:^|[\s(,=<>])\?(?=$|[\s),;])/g)].length;
  return named.size + qMarks;
}

function leadingVerb(text: string): string {
  const stripped = stripCommentsAndStrings(text).trim();
  const { body } = splitLeadingParameterList(stripped);
  const m = /^([A-Za-z]+)/.exec(body.trim());
  return m?.[1]?.toUpperCase() ?? "";
}

function isWriteStatement(text: string): boolean {
  const verb = leadingVerb(text);
  if (["DELETE", "UPDATE", "INSERT", "MERGE", "TRUNCATE", "CREATE", "ALTER", "DROP"].includes(verb)) {
    return true;
  }
  if (verb === "WITH") {
    return /\)\s*(DELETE|UPDATE|INSERT|MERGE)\b/i.test(text);
  }
  return false;
}

/**
 * Whether a captured workload query should offer "Open in editor":
 * - Parameterized write statements (`DELETE`/`UPDATE`/`INSERT`/`MERGE` with `@par0`, `$1`, `?`) can't and shouldn't be
 *   run ad-hoc from the editor.
 * - Read statements with more than 10 unbound placeholders remaining (after substituting any compiled parameter values
 *   from the captured plan) aren't practical to fill in by hand in the editor.
 */
export function canOpenQueryInEditor(rawText: string, preparedText?: string): boolean {
  const rawPlaceholders = countPlaceholders(rawText);
  if (rawPlaceholders === 0) return true;
  if (isWriteStatement(rawText)) return false;
  const remaining = preparedText !== undefined ? countPlaceholders(preparedText) : rawPlaceholders;
  return remaining <= MAX_EDITABLE_PLACEHOLDERS;
}

function splitTopLevelCommas(input: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let inSingle = false;
  let start = 0;
  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    if (ch === "'") inSingle = !inSingle;
    else if (!inSingle) {
      if (ch === "(") depth += 1;
      else if (ch === ")" && depth > 0) depth -= 1;
      else if (ch === "," && depth === 0) {
        parts.push(input.slice(start, i).trim());
        start = i + 1;
      }
    }
  }
  const tail = input.slice(start).trim();
  if (tail) parts.push(tail);
  return parts;
}

function parseCompiledValues(compiled: string | null | undefined): Map<string, string> {
  const map = new Map<string, string>();
  if (!compiled) return map;
  for (const part of splitTopLevelCommas(compiled)) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    const name = part.slice(0, eq).trim().toLowerCase();
    let val = part.slice(eq + 1).trim();
    if (val.startsWith("(") && val.endsWith(")")) {
      val = val.slice(1, -1).trim();
    }
    if (name && val) map.set(name, val);
  }
  return map;
}

/** `body` under a one-line SQL comment saying `note`. */
function noted(note: string, body: string): string {
  return `-- ${note}\n${body}`;
}

export function prepareRawQueryTextForEditor(text: string, engine: Engine): string {
  if (!admitEngine(engine)) return text;
  const { parameters, body } = splitLeadingParameterList(text);
  if (parameters) {
    return noted(t("ui.editor_sql.parameters", { parameters }), body);
  }
  if (countPlaceholders(body) > 0) {
    return noted(t("ui.editor_sql.placeholders"), body);
  }
  return body;
}

/**
 * Prepare a captured workload query for the editor:
 * - If the plan recorded compiled parameter values (`@par0 = N'...'`), substitute them into the statement so it can
 *   be explained or run right away.
 * - Otherwise, if parameter declarations or placeholders remain, add a short header comment noting the parameters
 *   to fill in.
 */
export function prepareQueryForEditor(query: QueryStat, engine: Engine): string {
  if (!admitEngine(engine)) return query.text;
  const { parameters: leadingParams, body } = splitLeadingParameterList(query.text);
  const params = query.parameters ?? leadingParams;
  const compiled =
    query.plan?.facts.compiled_parameters ??
    query.plans.find((p) => p.compiled)?.compiled ??
    query.plan?.props?.Parameters;
  const values = engineFacts(engine).at_prefixed_compiled_parameters ? parseCompiledValues(compiled) : new Map<string, string>();
  if (values.size > 0) {
    const replaced = body.replace(/(?<![@A-Za-z0-9_])@[A-Za-z0-9_]+\b/g, (token) => values.get(token.toLowerCase()) ?? token);
    if (replaced !== body) {
      return noted(t("ui.editor_sql.compiled_values", { compiled: compiled ?? "" }), replaced);
    }
  }
  if (params) {
    return noted(t("ui.editor_sql.parameters", { parameters: params }), body);
  }
  if (countPlaceholders(body) > 0) {
    return noted(t("ui.editor_sql.placeholders"), body);
  }
  return body;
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
