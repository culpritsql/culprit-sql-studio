import type { Finding } from "../gen/Finding";
import type { ForeignKey } from "../gen/ForeignKey";
import type { IndexStat } from "../gen/IndexStat";
import type { Message } from "../gen/Message";
import type { Report } from "../gen/Report";
import type { TableStat } from "../gen/TableStat";
import type { ColumnSort } from "../gen/ColumnSort";
import { concernsTable } from "./findings";
import { tableSignalWarning } from "./health";
import { SOURCE_IDS } from "./health-sources";
import { t } from "./i18n";

type TableName = Pick<TableStat, "schema" | "name">;

// Catalog rows carry resolved identifiers. Case folding is for the search box only.
const matchesTable = (table: TableName, schema: string, name: string) => table.schema === schema && table.name === name;

export const tableLabel = (t: TableName) => `${t.schema}.${t.name}`;

// List keys also serve as DOM ids. Escape each component before inserting the separator.
const keyPart = (name: string) => encodeURIComponent(name).replaceAll(".", "%2E");
export const tableKey = (t: TableName) => `${keyPart(t.schema)}.${keyPart(t.name)}`;

/** Return a navigable table key only when the snapshot catalog uniquely contains that exact table. */
export function catalogTableKey(tables: readonly TableName[] | undefined, schema: string, name: string): string | null {
  if (!tables) return null;
  let found: TableName | null = null;
  for (const table of tables) {
    if (!matchesTable(table, schema, name)) continue;
    if (found) return null;
    found = table;
  }
  return found ? tableKey(found) : null;
}

/** A table-level recommendation contributes one index to the advisor entry's add count. */
export function isIndexAddition(finding: Finding): boolean {
  return finding.subject.kind === "table" && finding.facts?.index_advice === "add";
}

export function isIndexCleanup(finding: Finding): boolean {
  return finding.facts?.index_advice === "cleanup";
}

const bare = (column: string) =>
  column
    .replace(/\s+(ASC|DESC)$/i, "")
    .replace(/[[\]"`]/g, "")
    .toLowerCase();

export function tableFindings(report: Report, table: TableStat): Finding[] {
  const tables = report.snapshot?.tables;
  if (tables && catalogTableKey(tables, table.schema, table.name) === null) return [];
  return report.findings.filter((finding) => concernsTable(finding, table));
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


/** `warn` when a finding about this very key calls for attention: most keys without an index are fine without one. */
export type Relation = { fk: ForeignKey; indexed: boolean | null; warn: boolean };

/** Foreign keys from this table (with whether an index serves each, as the checks decide) and to it. */
export function relations(report: Report, table: TableStat): { outgoing: Relation[]; incoming: ForeignKey[] } {
  const { foreign_keys } = report.snapshot;
  // Whether an index serves the key is the unindexed-foreign-key check's verdict (Summary.foreign_key_indexes).
  const verdict = (fk: ForeignKey) => {
    const matches = report.summary.foreign_key_indexes.filter((v) => v.schema === fk.schema && v.table === fk.table && v.name === fk.name);
    return matches.length === 1 ? matches[0]!.indexed : null;
  };
  const warn = (fk: ForeignKey) => tableSignalWarning(report, table, (f) =>
    f.facts?.refine_role === "unindexed-foreign-key" &&
    (f.facts.catalog_refs ?? []).some((ref) => ref.kind === "foreign-key" && ref.schema === fk.schema && ref.table === fk.table && ref.name === fk.name));
  const outgoing = foreign_keys.filter((fk) => matchesTable(table, fk.schema, fk.table)).map((fk) => ({ fk, indexed: verdict(fk), warn: warn(fk) }));
  const incoming = foreign_keys.filter((fk) => matchesTable(table, fk.ref_schema, fk.ref_table));
  return { outgoing, incoming };
}

/** The foreign keys from a table (with whether an index serves each) and to it. */
export type TableRelations = ReturnType<typeof relations>;

/** Whether the scan read every foreign key. An engine without them has no such source. */
export function foreignKeysRead({ snapshot }: Report): boolean {
  const state = snapshot.sources?.find(({ source }) => source === SOURCE_IDS.FOREIGN_KEYS)?.state;
  return state !== "partial" && state !== "unavailable";
}

/** Column name → the table it references through an unambiguous single-column foreign key. */
export function referenceOf(outgoing: Relation[], column: string): ForeignKey | null {
  const matches = outgoing.filter(({ fk }) => fk.columns.length === 1 && fk.columns[0] === column);
  return matches.length === 1 ? matches[0]!.fk : null;
}


export function nextColumnSort(order: ColumnSort | null, column: string): ColumnSort | null {
  return order?.column !== column ? { column, direction: "asc" } : order.direction === "asc" ? { column, direction: "desc" } : null;
}

/** A note in DDL: each of its lines a SQL comment. */
function sqlNote(note: string): string {
  return note.split("\n").map((line) => `-- ${line}`).join("\n");
}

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
  const entries = report.summary.table_ddls?.filter((d) => matchesTable(table, d.schema, d.table)) ?? [];
  const entry = entries.length === 1 ? entries[0] : undefined;
  if (!entry) return table.definition ? `${table.definition.trimEnd().replace(/;$/, "")};` : "";
  return entry.items
    .map((item) => (item.sql != null ? item.sql : item.note ? sqlNote(renderMessage(item.note)) : ""))
    .filter((block) => block.length > 0)
    .join("\n\n");
}
