import { describe, expect, test } from "bun:test";
import type { Report } from "../gen/Report";
import { partial } from "../test/fixtures";
import { indexKey, indexUsage } from "./index-usage";

describe("indexUsage", () => {
  test("dotted, quoted and case-distinct catalog names retain their own operator evidence", () => {
    const names = [
      { schema: "a.b", table: "c", index: "d" },
      { schema: "a", table: "b.c", index: "d" },
      { schema: "a", table: "b", index: "c.d" },
      { schema: "A", table: "b", index: "c.d" },
      { schema: "a", table: "B", index: "c.d" },
      { schema: "a", table: "b", index: "C.D" },
      { schema: "a", table: "b", index: "[c.d]" },
      { schema: '"a"', table: "b", index: "c.d" },
    ];
    const entries = names.map((name, i) => ({ ...name, query_id: String(i), ops: ["Seek", String(i)] }));
    const queries = entries.map(({ query_id }) => ({ id: query_id }));
    const report = partial<Report>({ snapshot: { workload: { queries } }, summary: { index_usage: entries } });
    const usage = indexUsage(report);
    expect(usage.size).toBe(entries.length);
    for (const [i, entry] of entries.entries()) {
      expect(usage.get(indexKey(entry.schema, entry.table, entry.index))).toEqual([{ query: queries[i], ops: entry.ops }]);
    }
  });

  test("keeps recorded order and skips unresolved query references", () => {
    const index = { schema: "public", table: "orders", index: "by_customer" };
    const queries = [{ id: "q1" }, { id: "q2" }];
    const entries = ["q2", "missing", "q1"].map((query_id) => ({ ...index, query_id, ops: ["Index Scan"] }));
    const report = partial<Report>({ snapshot: { workload: { queries } }, summary: { index_usage: entries } });
    expect(indexUsage(report).get(indexKey(index.schema, index.table, index.index))?.map((use) => use.query.id)).toEqual(["q2", "q1"]);
    report.snapshot.workload = null;
    expect(indexUsage(report).size).toBe(0);
  });

  test("only nonblank unique query ids can supply an index use, including peers without plans", () => {
    const index = { schema: "shop", table: "orders", index: "ix" };
    const queries = [
      { id: "dup", plan: { root: { op: "Seek" } } },
      { id: "dup" },
      { id: "" },
      { id: "  " },
      { id: "valid" },
      { id: " valid " },
    ];
    const entries = ["dup", "", "  ", "valid", " valid "].map((query_id) => ({ ...index, query_id, ops: ["Seek"] }));
    const report = partial<Report>({ snapshot: { workload: { queries } }, summary: { index_usage: entries } });
    const key = indexKey(index.schema, index.table, index.index);
    expect(indexUsage(report).get(key)?.map((use) => use.query.id)).toEqual(["valid", " valid "]);
    report.snapshot.workload!.queries.reverse();
    expect(indexUsage(report).get(key)?.map((use) => use.query.id)).toEqual(["valid", " valid "]);
  });

  test("absent or empty usage cannot be reconstructed from a plan's display labels", () => {
    const report = partial<Report>({
      snapshot: { workload: { queries: [{ id: "q", plan: { root: { object: "public.orders", index: "ix", op: "Index Scan", children: [] } } }] } },
      summary: {},
    });
    expect(indexUsage(report).size).toBe(0);
    report.summary.index_usage = [];
    expect(indexUsage(report).size).toBe(0);
  });
});
