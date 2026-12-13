import type { QueryStat } from "./report-workload";
import type { PlanNode } from "../gen/PlanNode";
import type { Report } from "../gen/Report";

export type IndexUse = { query: QueryStat; ops: string[] };

const clean = (s: string) => s.replace(/[[\]"`]/g, "").toLowerCase();

export function indexKey(schema: string, table: string, index: string): string {
  return `${clean(schema)}.${clean(table)}.${clean(index)}`;
}

function walk(node: PlanNode, visit: (n: PlanNode) => void): void {
  visit(node);
  node.children.forEach((c) => walk(c, visit));
}

function resolveSchema(report: Report, rawSchema: string, table: string, index: string): string | null {
  if (rawSchema) return rawSchema;
  const idxSchemas = new Set(
    report.snapshot.indexes
      .filter((i) => clean(i.table) === table && clean(i.name) === index)
      .map((i) => clean(i.schema)),
  );
  if (idxSchemas.size === 1) return [...idxSchemas][0]!;
  if (idxSchemas.size > 1) return null;
  const tblSchemas = new Set(
    report.snapshot.tables.filter((t) => clean(t.name) === table).map((t) => clean(t.schema)),
  );
  return tblSchemas.size === 1 ? [...tblSchemas][0]! : null;
}

/** Which captured query plans touch each index, keyed by `schema.table.index`, heaviest queries first. */
export function indexUsage(report: Report): Map<string, IndexUse[]> {
  const out = new Map<string, IndexUse[]>();
  const workloadQueries = report.snapshot.workload?.queries ?? [];
  const summaryUses = report.summary?.index_usage;
  if (summaryUses && summaryUses.length > 0) {
    const byId = new Map(workloadQueries.map((q) => [q.id, q]));
    for (const entry of summaryUses) {
      const query = byId.get(entry.query_id);
      if (!query) continue;
      const list = out.get(entry.key) ?? [];
      list.push({ query, ops: entry.ops });
      out.set(entry.key, list);
    }
    return out;
  }
  const queries = [...workloadQueries].sort((a, b) => b.total_time_ms - a.total_time_ms);
  for (const query of queries) {
    if (!query.plan) continue;
    const seen = new Map<string, Set<string>>();
    walk(query.plan.root, (n) => {
      if (!n.index || !n.object) return;
      const parts = clean(n.object).split(".");
      const table = parts.at(-1) ?? "";
      const rawSchema = parts.length >= 2 ? parts.at(-2) ?? "" : "";
      const schema = resolveSchema(report, rawSchema, table, clean(n.index));
      if (!schema) return;
      const key = indexKey(schema, table, n.index);
      if (!seen.has(key)) seen.set(key, new Set());
      seen.get(key)!.add(n.op);
    });
    seen.forEach((ops, key) => {
      if (!out.has(key)) out.set(key, []);
      out.get(key)!.push({ query, ops: [...ops] });
    });
  }
  return out;
}

export function plannedQueryCount(report: Report): number {
  return (report.snapshot.workload?.queries ?? []).filter((q) => q.plan).length;
}
