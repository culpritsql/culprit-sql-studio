import { expect, test } from "bun:test";
import type { IndexCandidate } from "../gen/IndexCandidate";
import type { IndexCleanup } from "../gen/IndexCleanup";
import type { TableAdvice } from "../gen/TableAdvice";
import { tableKey } from "../lib/schema-model";
import { partial } from "../test/fixtures";
import { advisorTableKey } from "./IndexAdvisor";

test("each advisor action opens the exact schema entry for dotted and escaped identifiers", () => {
  const target = { schema: "shop.v2", table: "order items%2E" };
  const expected = tableKey({ schema: target.schema, name: target.table });
  expect(expected).not.toBe(tableKey({ schema: "shop", name: "v2.order items%2E" }));
  expect(advisorTableKey({ kind: "add", key: "add:0", rank: 1, candidate: partial<IndexCandidate>(target) })).toBe(expected);
  expect(advisorTableKey({ kind: "cleanup", key: "cleanup:0", cleanup: partial<IndexCleanup>(target) })).toBe(expected);
  expect(advisorTableKey({ kind: "tables", key: "tables:0", table: partial<TableAdvice>(target) })).toBe(expected);
});
