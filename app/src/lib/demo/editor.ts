import type { Engine } from "../../gen/Engine";
import type { Report } from "../../gen/Report";
import type { SqlSyntax } from "../../gen/SqlSyntax";
import type { TablePreviewOptions } from "../../gen/TablePreviewOptions";
import type { Api } from "../api";
import { demoRows, demoTableRows } from "../demo-rows";
import { engineFacts } from "../engines";

type Grammar = {
  identifierQuote: string;
  extraQuotes?: string;
  backslash?: "strings" | "all" | "e-prefix";
  dollarQuote?: "identifier" | "word";
  goBatches?: boolean;
  topLimit?: boolean;
  nestedComments?: boolean;
  hashComments?: "always" | "space-or-bang";
  slashComments?: boolean;
};

// The generated manifest selects the grammar. The demo supports its usual quoting defaults.
const grammars: Record<SqlSyntax, Grammar> = {
  clickhouse: { identifierQuote: "`", extraQuotes: "‘“", backslash: "all", dollarQuote: "word",
    nestedComments: true, hashComments: "space-or-bang", slashComments: true },
  mssql: { identifierQuote: "[", goBatches: true, topLimit: true, nestedComments: true },
  postgres: { identifierQuote: '"', backslash: "e-prefix", dollarQuote: "identifier", nestedComments: true },
  mysql: { identifierQuote: "`", backslash: "strings", hashComments: "always" },
  sqlite: { identifierQuote: '"', extraQuotes: "[`" },
};

const GO_LINE = /[ \t]*GO(?:[ \t]+\d+)?[ \t]*(?:--[^\r\n]*)?(?:\r?\n|$)/iy;
const DOLLAR_TAG = /\$(?:[A-Za-z_][A-Za-z0-9_]*)?\$/y;
const DOLLAR_WORD_TAG = /\$\w*\$/y;
const TEMPLATE = /<(?:app_role|table|column|the statement[^>]*|[a-z]+_[a-z_]+)>|…|^OPTION\s*\(/i;
const READ_VERB = /^(select|with|values|explain)\b/i;
const MAX_PREVIEW_ROWS = 10_000;

/** Strip the configuration block included in some demo fixes before scanning SQL. */
function stripConfiguration(sql: string): string {
  let inSection = false;
  return sql.split("\n").filter((line) => {
    const text = line.trim();
    if (/^\[mysqld\]$/i.test(text)) {
      inSection = true;
      return false;
    }
    if (inSection && /^[a-z0-9_]+\s*=\s*[^;]+$/i.test(text)) return false;
    inSection = false;
    return true;
  }).join("\n");
}

function closingQuote(open: string): string {
  return open === "[" ? "]" : open === "‘" ? "’" : open === "“" ? "”" : open;
}

function quotedEnd(sql: string, start: number, close: string, escapes: boolean): number {
  for (let i = start + 1; i < sql.length; i++) {
    if (escapes && sql[i] === "\\") i++;
    else if (sql[i] === close) {
      if (sql[i + 1] !== close) return i + 1;
      i++;
    }
  }
  return sql.length;
}

function blockEnd(sql: string, start: number, nested: boolean): number {
  let depth = 1;
  for (let i = start + 2; i < sql.length; i++) {
    if (nested && sql.startsWith("/*", i)) {
      depth++;
      i++;
    } else if (sql.startsWith("*/", i)) {
      depth--;
      if (!depth) return i + 2;
      i++;
    }
  }
  return sql.length;
}

function opaqueToken(sql: string, i: number, grammar: Grammar): { end: number; code: string } | undefined {
  const ch = sql[i]!;
  const next = sql[i + 1] ?? "";
  const hashComment = ch === "#" && (grammar.hashComments === "always" ||
    (grammar.hashComments === "space-or-bang" && (!next || /[\s!]/.test(next))));
  if (sql.startsWith("--", i) || hashComment || (grammar.slashComments && sql.startsWith("//", i))) {
    const end = sql.indexOf("\n", i);
    return { end: end < 0 ? sql.length : end, code: " " };
  }
  if (sql.startsWith("/*", i)) return { end: blockEnd(sql, i, !!grammar.nestedComments), code: " " };
  if (ch === "$" && grammar.dollarQuote && !/[\w$]/.test(sql[i - 1] ?? "")) {
    const pattern = grammar.dollarQuote === "word" ? DOLLAR_WORD_TAG : DOLLAR_TAG;
    pattern.lastIndex = i;
    const delimiter = pattern.exec(sql)?.[0];
    if (delimiter) {
      const end = sql.indexOf(delimiter, i + delimiter.length);
      return { end: end < 0 ? sql.length : end + delimiter.length, code: " ?" };
    }
  }
  if (ch === "'" || ch === '"' || ch === grammar.identifierQuote || grammar.extraQuotes?.includes(ch)) {
    const escapePrefix = grammar.backslash === "e-prefix" && ch === "'" &&
      /[Ee]/.test(sql[i - 1] ?? "") && !/[\w$]/.test(sql[i - 2] ?? "");
    const escapes = grammar.backslash === "all" || (grammar.backslash === "strings" && (ch === "'" || ch === '"')) || escapePrefix;
    return { end: quotedEnd(sql, i, closingQuote(ch), escapes), code: " ?" };
  }
}

function prepareEditorSql(engine: Engine, raw: string): Awaited<ReturnType<Api["prepareEditorSql"]>> {
  const facts = engineFacts(engine);
  const grammar = grammars[facts.sql_syntax];
  if (!grammar) return { statements: [], can_open: false };
  const sql = stripConfiguration(raw);
  const statements: string[] = [];
  let allRead = true;
  let start = 0;
  let unmasked = 0;
  let masked = "";
  const finish = (end: number, next: number) => {
    const code = (masked + sql.slice(unmasked, end)).trim();
    if (code && !TEMPLATE.test(code)) {
      statements.push(sql.slice(start, end).trim());
      allRead &&= READ_VERB.test(code);
    }
    start = unmasked = next;
    masked = "";
  };
  for (let i = 0; i < sql.length;) {
    let separator = sql[i] === ";" ? 1 : 0;
    if (grammar.goBatches && (i === 0 || sql[i - 1] === "\n")) {
      GO_LINE.lastIndex = i;
      separator ||= GO_LINE.exec(sql)?.[0].length ?? 0;
    }
    if (separator) {
      finish(i, i + separator);
      i += separator;
    } else {
      const token = opaqueToken(sql, i, grammar);
      if (!token) {
        i++;
        continue;
      }
      masked += sql.slice(unmasked, i) + token.code;
      unmasked = i = token.end;
    }
  }
  finish(sql.length, sql.length);
  return { statements, can_open: statements.length > 0 && (facts.abilities.writes || allRead) };
}

function previewLimit(limit: number): number {
  return Math.max(1, Math.min(MAX_PREVIEW_ROWS, limit));
}

function previewSql(engine: Engine, options: TablePreviewOptions): string | null {
  const grammar = grammars[engineFacts(engine).sql_syntax];
  if (!grammar || !options.schema || !options.table || options.filter?.trim() || !Number.isSafeInteger(options.limit)) return null;
  const quote = (name: string) => {
    const open = grammar.identifierQuote;
    const close = closingQuote(open);
    const escaped = grammar.backslash === "all"
      ? name.replaceAll("\\", "\\\\").replaceAll(close, "\\" + close)
      : name.replaceAll(close, close + close);
    return open + escaped + close;
  };
  const limit = previewLimit(options.limit);
  const head = grammar.topLimit ? "SELECT TOP (" + limit + ")" : "SELECT";
  const order = options.order ? " ORDER BY " + quote(options.order.column) + (options.order.direction === "desc" ? " DESC" : " ASC") : "";
  const tail = grammar.topLimit ? "" : " LIMIT " + limit;
  return head + " * FROM " + quote(options.schema) + "." + quote(options.table) + order + tail;
}

type DemoEditor = Pick<Api, "prepareEditorSql" | "previewSql" | "previewTable" | "run">;

export function demoEditor(
  reportFor: (name: string) => Report | null,
  unsupported: () => Promise<never>,
  unsupportedFilter: () => Promise<never>,
): DemoEditor {
  return {
    prepareEditorSql: async (engine, raw) => prepareEditorSql(engine, raw),
    previewSql: async (engine, options) => previewSql(engine, options),
    previewTable: async (name, options) => {
      if (options.filter?.trim()) return unsupportedFilter();
      const report = reportFor(name);
      if (!report) return unsupported();
      const sql = previewSql(report.snapshot.server.engine, options);
      if (!sql) return unsupported();
      const result = demoTableRows(report, options.schema, options.table, previewLimit(options.limit));
      if (!result) return unsupported();
      if (options.order) {
        const { column, direction } = options.order;
        const index = result.columns.indexOf(column);
        if (index >= 0) result.rows.sort((a, b) => {
          const [av, bv] = [a[index], b[index]];
          const compare = av == null ? bv == null ? 0 : -1 : bv == null ? 1 : typeof av === "number" && typeof bv === "number" ? av - bv : String(av).localeCompare(String(bv));
          return direction === "desc" ? -compare : compare;
        });
      }
      return { sql, result };
    },
    run: async (name, sql) => demoRows(reportFor(name), sql) ?? unsupported(),
  };
}
