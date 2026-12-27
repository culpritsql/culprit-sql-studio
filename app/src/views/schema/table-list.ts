import type { Report } from "../../gen/Report";
import type { Severity } from "../../gen/Severity";
import type { TableStat } from "../../gen/TableStat";
import {
  fuzzy, isIndexAddition, isIndexCleanup, type Match, tableFindings, tableKey, tableLabel,
} from "../../lib/schema-model";
import { largestKnownFirst } from "../../lib/known-order";

export const TABLE_SORTS = ["size", "rows", "findings", "name"] as const;
export type TableSort = typeof TABLE_SORTS[number];

type TableRow = {
  table: TableStat;
  key: string;
  titles: string[];
  worst: Severity | null;
};

export type TableMatch = TableRow & Match;
const SEVERITY_RANK = { high: 3, medium: 2, low: 1 } as const;
const NAME_MATCH_BONUS = 500;

/** Report facts stay fixed while the user types, changes sort or moves between rows. */
export function tableCatalog(report: Report) {
  const schemas = new Set<string>();
  let maxBytes = 1;
  const rows = report.snapshot.tables.map((table): TableRow => {
    schemas.add(table.schema);
    maxBytes = Math.max(maxBytes, table.total_bytes ?? 0);
    const findings = tableFindings(report, table);
    const worst = findings.reduce<Severity | null>((prior, { severity }) =>
      prior === null || SEVERITY_RANK[severity] > SEVERITY_RANK[prior] ? severity : prior, null);
    return { table, key: tableKey(table), titles: findings.map((finding) => finding.title), worst };
  });
  return {
    rows,
    maxBytes,
    schemaCount: schemas.size,
    databaseBytes: report.snapshot.server.database_size_bytes,
    // The pinned row counts individual indexes. The advisor owns the schema-wide foreign-key finding.
    toAdd: report.findings.filter(isIndexAddition).length,
    toClean: report.findings.filter(isIndexCleanup).length,
  };
}

export type TableCatalog = ReturnType<typeof tableCatalog>;

function matchName(table: TableStat, query: string): Match | null {
  const name = fuzzy(table.name, query);
  if (name) return { score: name.score + NAME_MATCH_BONUS, hits: name.hits };
  const qualified = fuzzy(tableLabel(table), query);
  if (!qualified) return null;
  // Only the name is rendered inside the row. The schema has its own heading.
  const offset = table.schema.length + 1;
  return { score: qualified.score, hits: qualified.hits.filter((hit) => hit >= offset).map((hit) => hit - offset) };
}

function largestFirst(a: TableRow, b: TableRow): number {
  return largestKnownFirst(a.table.total_bytes, b.table.total_bytes);
}

const compare: Record<TableSort, (a: TableRow, b: TableRow) => number> = {
  size: largestFirst,
  rows: (a, b) => largestKnownFirst(a.table.rows, b.table.rows),
  findings: (a, b) =>
    b.titles.length - a.titles.length ||
    (SEVERITY_RANK[b.worst ?? "low"] ?? 0) - (SEVERITY_RANK[a.worst ?? "low"] ?? 0) ||
    largestFirst(a, b),
  name: (a, b) => a.table.name.localeCompare(b.table.name),
};

export function tableResults(catalog: TableCatalog, query: string, sort: TableSort) {
  const filtering = query.trim().length > 0;
  const matches: TableMatch[] = [];
  for (const row of catalog.rows) {
    const match = matchName(row.table, query);
    if (match) matches.push({ ...row, ...match });
  }
  matches.sort((a, b) => (filtering ? b.score - a.score : 0) || compare[sort](a, b));

  const bySchema = new Map<string, TableMatch[]>();
  for (const match of matches) {
    const group = bySchema.get(match.table.schema);
    if (group) group.push(match);
    else bySchema.set(match.table.schema, [match]);
  }
  const groups = [...bySchema].sort(([a, left], [b, right]) => right.length - left.length || a.localeCompare(b));
  // Keyboard movement follows the grouped display order, even when another schema has a stronger hit.
  return { query, sort, filtering, groups, ordered: groups.flatMap(([, rows]) => rows) };
}

type TableResults = ReturnType<typeof tableResults>;

/** A filter may hide an explicit selection. Keep the detail open without selecting an unrelated row. */
export function tableSelection(catalog: TableCatalog, results: TableResults, selected: string | null) {
  const index = results.ordered.findIndex((row) => row.key === selected);
  if (index >= 0) return { current: results.ordered[index], visibleIndex: index };
  if (results.filtering && selected !== null) {
    const kept = catalog.rows.find((row) => row.key === selected);
    if (kept) return { current: kept, visibleIndex: -1 };
  }
  return { current: results.ordered[0], visibleIndex: results.ordered.length ? 0 : -1 };
}

export function stepTable(results: TableResults, visibleIndex: number, direction: 1 | -1): string | undefined {
  const from = Math.max(0, visibleIndex);
  const next = Math.min(results.ordered.length - 1, Math.max(0, from + direction));
  return results.ordered[next]?.key;
}
