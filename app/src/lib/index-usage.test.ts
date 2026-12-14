import { describe, expect, test } from "bun:test";
import { indexUsage } from "./index-usage";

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
    const queries = entries.map(({ query_id }) => ({ id: query_id, text: "select 1" }));
    const usesOf = indexUsage(entries, queries);
    for (const [i, entry] of entries.entries()) {
      expect(usesOf({ schema: entry.schema, table: entry.table, name: entry.index })).toEqual([{ query: queries[i]!, ops: entry.ops }]);
    }
  });

  test("keeps recorded order and skips unresolved query references", () => {
    const index = { schema: "public", table: "orders", index: "by_customer" };
    const catalog = { schema: index.schema, table: index.table, name: index.index };
    const queries = [{ id: "q1", text: "select 1" }, { id: "q2", text: "select 2" }];
    const entries = ["q2", "missing", "q1"].map((query_id) => ({ ...index, query_id, ops: ["Index Scan"] }));
    expect(indexUsage(entries, queries)(catalog).map((use) => use.query.id)).toEqual(["q2", "q1"]);
    expect(indexUsage(entries, undefined)(catalog)).toEqual([]);
  });

  test("only nonblank unique query ids can supply an index use, including peers without plans", () => {
    const index = { schema: "shop", table: "orders", index: "ix" };
    const catalog = { schema: index.schema, table: index.table, name: index.index };
    const queries = [
      { id: "dup", text: "one", plan: { root: { op: "Seek" } } },
      { id: "dup", text: "another" },
      { id: "", text: "" },
      { id: "  ", text: "" },
      { id: "valid", text: "first" },
      { id: " valid ", text: "second" },
    ];
    const entries = ["dup", "", "  ", "valid", " valid "].map((query_id) => ({ ...index, query_id, ops: ["Seek"] }));
    const ids = () => indexUsage(entries, queries)(catalog).map((use) => use.query.id);
    expect(ids()).toEqual(["valid", " valid "]);
    queries.reverse();
    expect(ids()).toEqual(["valid", " valid "]);
  });

  test("absent or empty usage cannot be reconstructed from a plan's display labels", () => {
    const queries = [{ id: "q", text: "query", plan: { root: { object: "public.orders", index: "ix", op: "Index Scan", children: [] } } }];
    const catalog = { schema: "public", table: "orders", name: "ix" };
    expect(indexUsage(undefined, queries)(catalog)).toEqual([]);
    expect(indexUsage([], queries)(catalog)).toEqual([]);
  });
});
