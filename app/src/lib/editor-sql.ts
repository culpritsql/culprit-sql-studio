import type { Engine } from "../gen/Engine";
import { can, engineFacts, sqlSyntax } from "./engines";
import type { Finding } from "../gen/Finding";
import type { QueryStat } from "../gen/QueryStat";
import type { SqlSyntax } from "../gen/SqlSyntax";
import { t } from "./i18n";

const DOLLAR_TAG_RE = /^\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/;
const GO_LINE_RE = /^[ \t]*GO(?:[ \t]+\d+)?[ \t]*(?:--[^\r\n]*)?(?:\r?\n|$)/i;
const TEMPLATE_PLACEHOLDER_RE = /<(?:app_role|table|column|the statement[^>]*|[a-z]+_[a-z_]+)>/i;
const SQL_WORD_START_RE = /[A-Za-z_@\u0080-\uFFFF]/;
const SQL_WORD_PART_RE = /[\w$@#\u0080-\uFFFF]/;
const ESCAPING_STRING_RE = /'(?:''|\\[\s\S]|[^'\\])*'/g;
const LITERAL_STRING_RE = /'(?:''|[^'])*'/g;
const POSTGRES_STRING_OR_WORD_RE = new RegExp(
  `([Ee])${ESCAPING_STRING_RE.source}|${SQL_WORD_START_RE.source}${SQL_WORD_PART_RE.source}*|${LITERAL_STRING_RE.source}`,
  "g",
);

type SingleQuoteEscapes = "literal" | "backslash" | "e-prefix";

// Match culprit-core/src/sql/scanner.rs:30–32 and sql/lexer.rs:37–61,305–309.
// The editor uses native defaults without access to NO_BACKSLASH_ESCAPES or standard_conforming_strings.
const SINGLE_QUOTE_ESCAPES: Record<SqlSyntax, SingleQuoteEscapes> = {
  clickhouse: "backslash",
  mssql: "literal",
  postgres: "e-prefix",
  mysql: "backslash",
  sqlite: "literal",
};

/** Strip non-SQL `[mysqld]` INI configuration sections included in some MySQL config recommendations. */
export function stripMyCnfBlocks(sql: string): string {
  const lines = sql.split("\n");
  const out: string[] = [];
  let inIniSection = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (/^\[mysqld\]$/i.test(trimmed)) {
      inIniSection = true;
      continue;
    }
    if (inIniSection) {
      if (trimmed === "" || trimmed.startsWith("--") || trimmed.startsWith("/*")) {
        inIniSection = false;
        out.push(line);
        continue;
      }
      if (/^[a-z0-9_]+\s*=\s*[^;]+$/i.test(trimmed)) {
        continue;
      }
      inIniSection = false;
    }
    out.push(line);
  }
  return out.join("\n");
}

function stripCommentsAndStrings(sql: string, escapes?: SingleQuoteEscapes): string {
  const withoutComments = sql
    .replace(/--.*$/gm, " ")
    .replace(/\/\*[\s\S]*?\*\//g, " ");
  // Keep the existing mask for workbench helpers and when the escape rule cannot affect the text.
  if (escapes === undefined || !withoutComments.includes("\\")) {
    return withoutComments.replace(/'(?:''|\\'|[^'])*'/g, "''");
  }
  if (escapes === "backslash") return withoutComments.replace(ESCAPING_STRING_RE, "''");
  if (escapes === "literal") return withoutComments.replace(LITERAL_STRING_RE, "''");
  return withoutComments.replace(POSTGRES_STRING_OR_WORD_RE, (token, prefix?: string) => {
    if (prefix) return `${prefix}''`;
    return token.startsWith("'") ? "''" : token;
  });
}

/** True when a statement contains unedited template placeholders (`<app_role>`, `<table>`, `…`) or is a bare `OPTION (...)` hint. */
export function isTemplateOrFragmentStatement(stmt: string, escapes?: SingleQuoteEscapes): boolean {
  const stripped = stripCommentsAndStrings(stmt, escapes).trim();
  if (!stripped) return true;
  if (TEMPLATE_PLACEHOLDER_RE.test(stripped) || stripped.includes("…")) return true;
  if (/^OPTION\s*\(/i.test(stripped)) return true;
  return false;
}

/** True when a SQL slice contains at least one non-whitespace, non-comment character. */
export function hasExecutableSql(sql: string): boolean {
  let i = 0;
  while (i < sql.length) {
    const ch = sql[i]!;
    const next = sql[i + 1];
    if (/\s/.test(ch) || ch === ";") {
      i += 1;
      continue;
    }
    if (ch === "-" && next === "-") {
      const nl = sql.indexOf("\n", i + 2);
      if (nl === -1) return false;
      i = nl + 1;
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = sql.indexOf("*/", i + 2);
      if (end === -1) return false;
      i = end + 2;
      continue;
    }
    return true;
  }
  return false;
}

/**
 * Split a SQL script or selection into individual top-level `;`- or `GO`-separated statements,
 * respecting single/double/backtick/bracket quotes, PostgreSQL dollar-quoting, and comments.
 * Segments that contain only comments, `[mysqld]` INI blocks, or unedited `<placeholder>` templates are omitted.
 */
export function splitSqlStatements(rawText: string, engine: Engine): string[] {
  const syntax = sqlSyntax(engine);
  if (!syntax) return [];
  const docText = stripMyCnfBlocks(rawText);
  const escapes = SINGLE_QUOTE_ESCAPES[syntax];
  const statements: string[] = [];
  for (let start = 0; start < docText.length; ) {
    const boundary = findStatementBoundary(docText, start, escapes, { allowLeadingGo: true });
    const slice = docText.slice(start, boundary.separatorStart).trim();
    if (hasExecutableSql(slice) && !isTemplateOrFragmentStatement(slice, escapes)) {
      statements.push(slice);
    }
    start = boundary.nextStart;
  }
  return statements;
}

type StatementBoundary = { separatorStart: number; nextStart: number; statementEnd: number | undefined };

function findStatementBoundary(
  docText: string,
  from: number,
  escapes: SingleQuoteEscapes,
  { allowLeadingGo }: { allowLeadingGo: boolean },
): StatementBoundary {
  let closeQuote: string | null = null;
  let wordStart: number | undefined;
  let backslashEscapes = false;
  let lastTokenEnd: number | undefined;
  for (let i = from; i < docText.length; i++) {
    const ch = docText[i]!;
    const next = docText[i + 1];
    if (closeQuote !== null) {
      if (backslashEscapes && ch === "\\" && next !== undefined) {
        i += 1;
      } else if (ch === closeQuote) {
        if (next === closeQuote) {
          i += 1;
        } else {
          closeQuote = null;
        }
      }
      if (!/\s/.test(ch)) lastTokenEnd = i + 1;
      continue;
    }
    if ((allowLeadingGo || i > from) && (i === 0 || docText[i - 1] === "\n")) {
      const goMatch = GO_LINE_RE.exec(docText.slice(i));
      if (goMatch) return { separatorStart: i, nextStart: i + goMatch[0].length, statementEnd: lastTokenEnd };
    }
    if (ch === ";") return { separatorStart: i, nextStart: i + 1, statementEnd: i + 1 };
    if (ch === "$") {
      const tag = DOLLAR_TAG_RE.exec(docText.slice(i))?.[0];
      if (tag) {
        const close = docText.indexOf(tag, i + tag.length);
        lastTokenEnd = close === -1 ? docText.length : close + tag.length;
        wordStart = undefined;
        i = lastTokenEnd - 1;
        continue;
      }
    }
    if (ch === "-" && next === "-") {
      const end = docText.indexOf("\n", i + 2);
      if (end === -1) break;
      wordStart = undefined;
      i = end;
      continue;
    }
    if (ch === "/" && next === "*") {
      const end = docText.indexOf("*/", i + 2);
      if (end === -1) break;
      wordStart = undefined;
      i = end + 1;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`" || ch === "[") {
      closeQuote = ch === "[" ? "]" : ch;
      const preceding = docText[i - 1];
      const escapePrefix = escapes === "e-prefix" && wordStart === i - 1 && (preceding === "E" || preceding === "e");
      backslashEscapes = ch === "'" && (escapes === "backslash" || escapePrefix);
      wordStart = undefined;
    } else if (escapes === "e-prefix") {
      if (wordStart === undefined) {
        if (SQL_WORD_START_RE.test(ch)) wordStart = i;
      } else if (!SQL_WORD_PART_RE.test(ch)) {
        wordStart = undefined;
      }
    }
    if (!/\s/.test(ch)) lastTokenEnd = i + 1;
  }
  return { separatorStart: docText.length, nextStart: docText.length, statementEnd: lastTokenEnd };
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
 * Whether a recommendation / fix SQL block should offer "Open in editor":
 * - Must contain at least one runnable SQL statement (not a pure comment, `[mysqld]` INI snippet, `OPTION (...)`
 *   query-hint fragment, or unedited `<placeholder>` / `…` template).
 * - On SQLite (which Culprit opens strictly read-only), only read statements (`SELECT`, `WITH`, `VALUES`, `EXPLAIN`)
 *   can run in the editor.
 */
export function canOpenFixInEditor(sql: string | null | undefined, engine: Engine): boolean {
  if (!sql) return false;
  const stmts = splitSqlStatements(sql, engine);
  if (stmts.length === 0) return false;
  if (!can(engine, "writes")) {
    return stmts.every((s) => ["SELECT", "WITH", "VALUES", "EXPLAIN"].includes(leadingVerb(s)));
  }
  return true;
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
  if (!sqlSyntax(engine)) return text;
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
  if (!sqlSyntax(engine)) return query.text;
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

/** The complete statement range still owned by a lint finding, including its terminator. */
export function locateStatementSpan(docText: string, f: { facts?: Finding["facts"] }, engine: Engine): [number, number] | null {
  const statement = f.facts?.statement;
  // A source-less finding, or one from a retired lint request, cannot authorize an edit.
  if (!sqlSyntax(engine) || !statement || docText.slice(statement.start, statement.end) !== statement.sql) return null;
  const end = statementEndOffset(docText, statement.start, statement.end, engine);
  if (end < statement.end) return null;
  const remaining = docText.slice(statement.end, end).trim();
  if (remaining !== "" && remaining !== ";") return null;
  return [statement.start, end];
}

/** The diagnostic highlights the first line; edits use the complete owned statement range. */
export function locateFindingSpan(docText: string, f: { facts?: Finding["facts"] }, engine: Engine): [number, number] | null {
  const span = locateStatementSpan(docText, f, engine);
  return span ? lineSpanFromOffset(docText, span[0]) : null;
}

/** Find the end offset (including the terminating `;`) of the statement starting at `from`. */
export function statementEndOffset(docText: string, from: number, fallbackTo: number, engine: Engine): number {
  const syntax = sqlSyntax(engine);
  if (!syntax) return fallbackTo;
  return findStatementBoundary(docText, from, SINGLE_QUOTE_ESCAPES[syntax], { allowLeadingGo: false }).statementEnd ?? fallbackTo;
}
