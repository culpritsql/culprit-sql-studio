import { expect, test } from "bun:test";
import { queryLabel, queryLabelParts } from "./query-label";

test("a query is named by its verb, table and key predicate", () => {
  expect(queryLabel({ text: "SELECT * FROM shop.orders WHERE customer_id = $1" })).toBe("SELECT orders · customer_id = $1");
  expect(queryLabel({ text: "UPDATE STATISTICS dbo.orders WITH FULLSCAN" })).toBe("UPDATE STATISTICS orders");
  expect(queryLabel({ text: "EXEC dbo.usp_orders @id = 1" })).toBe("EXEC usp_orders");
});

test("a statement without a table says its verb once", () => {
  expect(queryLabel({ text: "DISCARD ALL" })).toBe("DISCARD ALL");
  expect(queryLabel({ text: "COMMIT" })).toBe("COMMIT");
  expect(queryLabel({ text: "begin" })).toBe("BEGIN");
  expect(queryLabel({ text: "/* culprit */ CREATE DATABASE shop" })).toBe("CREATE DATABASE shop");
  expect(queryLabelParts({ text: "DISCARD ALL" })).toEqual({ verb: "DISCARD", target: null, predicate: null, rest: "ALL" });
});

test("long statements are cut and missing text has no name", () => {
  const label = queryLabel({ text: `SET search_path TO ${"x".repeat(200)}` });
  expect(label!.length).toBeLessThanOrEqual(80);
  expect(label!.endsWith("…")).toBe(true);
  expect(queryLabel({ text: null })).toBeNull();
  expect(queryLabel({ text: "   " })).toBeNull();
});

test("a name without its predicate carries no values", () => {
  expect(queryLabel({ text: "SELECT * FROM shop.orders WHERE email = 'ann@example.com'" }, { predicate: false })).toBe("SELECT orders");
  expect(queryLabel({ text: "SET application_name = 'billing'" }, { predicate: false })).toBe("SET application_name = '…'");
});
