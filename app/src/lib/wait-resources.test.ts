import { expect, test } from "bun:test";
import { waitResourceLabel } from "./wait-resources";

const id = "KEY: 5:72057594043432960";
const row = (original?: string) => waitResourceLabel({ kind: "data-lock", native: { id, original, qualifiers: {} } });

test("two rows of one table have different names, with or without the hash of their keys", () => {
  expect(row(`${id} (8194443284a0)`)).toContain(`${id} (8194443284a0)`);
  expect(row("withheld-1")).toContain(`${id} (withheld-1)`);
  expect(row("withheld-1")).not.toBe(row("withheld-2"));
});

test("a lock whose name has no value is shown as the server names it", () => {
  expect(row()).toContain(id);
  expect(row()).not.toContain("(");
});
