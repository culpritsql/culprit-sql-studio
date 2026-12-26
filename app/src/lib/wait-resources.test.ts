import { expect, test } from "bun:test";
import { waitResourceLabel } from "./wait-resources";

test("two rows of one table have different names as long as their hashes are there", () => {
  const row = (qualifiers: Record<string, string>) => waitResourceLabel({ kind: "data-lock", native: { id: "KEY: 5:72057594043432960", qualifiers } });
  expect(row({ value_hash: "8194443284a0" })).toContain("KEY: 5:72057594043432960 (8194443284a0)");
  expect(row({ value_hash: "8194443284a0" })).not.toBe(row({ value_hash: "61a06abd401c" }));
  expect(row({})).toContain("KEY: 5:72057594043432960");
  expect(row({})).not.toContain("(");
});
