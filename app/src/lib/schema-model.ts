import type { Engine } from "../gen/Engine";
import type { SqlSyntax } from "../gen/SqlSyntax";
import type { Finding } from "../gen/Finding";
import type { ForeignKey } from "../gen/ForeignKey";
import type { IndexStat } from "../gen/IndexStat";
import type { Message } from "../gen/Message";
import type { Report } from "../gen/Report";
import type { TableStat } from "../gen/TableStat";
import type { TablePreviewOptions } from "../gen/TablePreviewOptions";
import type { ColumnSort } from "../gen/ColumnSort";
import { sqlSyntax } from "./engines";
import { key, t } from "./i18n";

export const tableKey = (t: { schema: string; name: string }) => `${t.schema}.${t.name}`;

const bare = (column: string) =>
  column
    .replace(/\s+(ASC|DESC)$/i, "")
    .replace(/[[\]"`]/g, "")
    .toLowerCase();

/** Findings about a table: its own, its indexes', and table-level ones named without the schema (`customers.email`). */
export function tableFindings(report: Report, table: TableStat): Finding[] {
  const qualified = tableKey(table).toLowerCase();
  const short = table.name.toLowerCase();
  return report.findings.filter((f) => {
    if (f.subject.kind !== "table" && f.subject.kind !== "index") return false;
    const name = f.subject.name.toLowerCase();
    return name === qualified || name.startsWith(`${qualified}.`) || name === short || name.startsWith(`${short}.`);
  });
}

export type Match = { score: number; hits: number[] };

/** Fuzzy subsequence match of `query` in `text`; contiguous runs, word starts and name prefixes score higher. */
export function fuzzy(text: string, query: string): Match | null {
  const q = query.trim().toLowerCase();
  if (!q) return { score: 0, hits: [] };
  const t = text.toLowerCase();
  const direct = t.indexOf(q);
  if (direct >= 0) {
    const atWord = direct === 0 || /[._\s-]/.test(t[direct - 1] ?? "");
    return {
      score: 1000 - direct + (atWord ? 200 : 0) + q.length * 10,
      hits: [...Array(q.length).keys()].map((i) => direct + i),
    };
  }
  const hits: number[] = [];
  let score = 0;
  let from = 0;
  for (const ch of q) {
    const at = t.indexOf(ch, from);
    if (at < 0) return null;
    const previous = hits.at(-1);
    score += previous === at - 1 ? 8 : 1;
    if (at === 0 || /[._\s-]/.test(t[at - 1] ?? "")) score += 5;
    hits.push(at);
    from = at + 1;
  }
  return { score, hits };
}

export type Membership = {
  index: IndexStat;
  position: number | null;
  included: boolean;
};

/** The indexes a column takes part in: as a key (with its position) or as an included column. */
export function columnMembership(indexes: IndexStat[], column: string): Membership[] {
  const name = column.toLowerCase();
  return indexes.flatMap((index): Membership[] => {
    const position = index.columns.map(bare).indexOf(name);
    if (position >= 0) return [{ index, position, included: false }];
    if (index.include.map(bare).includes(name)) return [{ index, position: null, included: true }];
    return [];
  });
}


export type Relation = { fk: ForeignKey; indexed: boolean | null };

/** Foreign keys from this table (with whether an index serves each, as the checks decide) and to it. */
export function relations(report: Report, table: TableStat): { outgoing: Relation[]; incoming: ForeignKey[] } {
  const { foreign_keys } = report.snapshot;
  const same = (schema: string, name: string) => schema.toLowerCase() === table.schema.toLowerCase() && name.toLowerCase() === table.name.toLowerCase();
  // Whether an index serves the key is the unindexed-foreign-key check's verdict (Summary.foreign_key_indexes).
  const verdict = (fk: ForeignKey) =>
    report.summary.foreign_key_indexes.find((v) => v.schema === fk.schema && v.table === fk.table && v.name === fk.name)?.indexed ?? null;
  const outgoing = foreign_keys.filter((fk) => same(fk.schema, fk.table)).map((fk) => ({ fk, indexed: verdict(fk) }));
  const incoming = foreign_keys.filter((fk) => same(fk.ref_schema, fk.ref_table));
  return { outgoing, incoming };
}

/** The foreign keys from a table (with whether an index serves each) and to it. */
export type TableRelations = ReturnType<typeof relations>;

/** Column name → the table it references through a single-column foreign key. */
export function referenceOf(outgoing: Relation[], column: string): ForeignKey | null {
  const name = column.toLowerCase();
  return outgoing.find((r) => r.fk.columns.length === 1 && bare(r.fk.columns[0] ?? "") === name)?.fk ?? null;
}


function quoteIdent(syntax: SqlSyntax, name: string): string {
  switch (syntax) {
    case "mssql":
      return `[${name.replaceAll("]", "]]")}]`;
    case "clickhouse":
      return "`" + name.replaceAll("\\", "\\\\").replaceAll("`", "\\`") + "`";
    case "mysql":
      return `\`${name.replaceAll("`", "``")}\``;
    case "postgres":
    case "sqlite":
      return `"${name.replaceAll('"', '""')}"`;
  }
}

/** A read-only statement for the first `limit` rows of a table, with every name quoted for the engine. */
export function previewSql(engine: Engine, table: Pick<TableStat, "schema" | "name">, limit: number, options?: Pick<TablePreviewOptions, "filter" | "order">): string | null {
  const syntax = sqlSyntax(engine);
  if (!syntax) return null;
  const name = `${quoteIdent(syntax, table.schema)}.${quoteIdent(syntax, table.name)}`;
  let sql = syntax === "mssql" ? `SELECT TOP (${limit}) * FROM ${name}` : `SELECT * FROM ${name}`;
  if (options?.filter?.trim()) sql += ` WHERE (\n${options.filter.trim()}\n)`;
  if (options?.order) sql += ` ORDER BY ${quoteIdent(syntax, options.order.column)} ${options.order.direction.toUpperCase()}`;
  if (syntax !== "mssql") sql += ` LIMIT ${limit}`;
  return sql;
}

export function nextColumnSort(order: ColumnSort | null, column: string): ColumnSort | null {
  return order?.column !== column ? { column, direction: "asc" } : order.direction === "asc" ? { column, direction: "desc" } : null;
}

/** A note in DDL: each of its lines a SQL comment. */
function sqlNote(note: string): string {
  return note.split("\n").map((line) => `-- ${line}`).join("\n");
}

const CLICKHOUSE_DDL_NOTE = key("provider.clickhouse.ddl");

function renderMessage(msg: Message): string {
  switch (msg.kind) {
    case "text":
      return msg.text;
    case "sequence":
      return msg.messages.map(renderMessage).join(msg.separator);
    case "catalog": {
      const args: Record<string, string | number> = {};
      for (const [k, v] of Object.entries(msg.arguments)) {
        args[k] = v.kind === "message" ? renderMessage(v.value) : v.kind === "date-span" ? `${v.value.from}–${v.value.to}` : v.value;
      }
      return t(msg.key, args);
    }
  }
}

/** Rebuilt or captured DDL for `table`, produced by the Rust dialect (`Summary.table_ddls`). */
export function tableDdl(report: Report, table: Pick<TableStat, "schema" | "name" | "definition">): string {
  void CLICKHOUSE_DDL_NOTE;
  const entry = report.summary.table_ddls?.find(
    (d) => d.schema.toLowerCase() === table.schema.toLowerCase() && d.table.toLowerCase() === table.name.toLowerCase(),
  );
  if (!entry) return table.definition ? `${table.definition.trimEnd().replace(/;$/, "")};` : "";
  if (!entry.items?.length) return entry.text;
  return entry.items
    .map((item) => (item.sql != null ? item.sql : item.note ? sqlNote(renderMessage(item.note)) : ""))
    .filter((block) => block.length > 0)
    .join("\n\n");
}
