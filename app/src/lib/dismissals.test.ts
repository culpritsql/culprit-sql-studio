import { expect, test } from "bun:test";
import type { Engine } from "../gen/Engine";
import type { Report } from "../gen/Report";
import { partial } from "../test/fixtures";
import { dismissalScope, dismissedFindings, loadDismissals, toggleDismissal } from "./dismissals";

const report = (connection: string, id: string, engine: Engine = "postgres") =>
  partial<Report>({ snapshot: { connection, id, server: { engine }, taken_at: "2026-01-01T00:00:00Z" } });
const target = { name: "shop", engine: "postgres", preference_scope: "saved" } as const;
const finding = "duplicate-index:shop.orders.ix_orders_status";

test("dismissals follow a saved target across restart, rescan and rename and stay separate from imported reports", () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, "localStorage");
  const values = new Map([["culprit.dismissed", JSON.stringify({ [finding]: true })]]);
  const storage = { getItem: (key: string) => values.get(key) ?? null, setItem: (key: string, value: string) => values.set(key, value) };
  Object.defineProperty(globalThis, "localStorage", { value: storage, configurable: true });
  try {
    const first = report("shop", "original");
    const scope = dismissalScope(first, target);
    const previous = loadDismissals();
    const next = toggleDismissal(previous, scope, finding);
    expect(dismissedFindings(previous, scope).size).toBe(0);
    expect(dismissedFindings(next, scope).has(finding)).toBe(true);
    const saved = loadDismissals();
    const renamed = dismissalScope(report("orders", "rescan"), { ...target, name: "orders" });
    expect(dismissedFindings(saved, renamed).has(finding)).toBe(true);
    for (const other of [
      dismissalScope(first, { ...target, preference_scope: "recreated" }),
      dismissalScope(report("stage", "original"), { ...target, preference_scope: "staging", name: "stage" }),
      dismissalScope(report("shop", "original", "mysql"), { ...target, engine: "mysql" }),
      dismissalScope(first), dismissalScope(first, { ...target, preference_scope: "" }),
    ]) expect(dismissedFindings(saved, other).size).toBe(0);
    expect(toggleDismissal(saved, renamed, finding).size).toBe(0);
    expect(loadDismissals().size).toBe(0);
    expect(values.has("culprit.dismissed")).toBe(true);

    for (const invalid of ["{", "null", "[null]", '[["saved",[123]]]']) {
      values.set("culprit.dismissed.v2", invalid);
      expect(loadDismissals().size).toBe(0);
    }
    const imported = dismissalScope(first);
    expect(imported).not.toBe(dismissalScope(report("shop", "new")));
    const external = toggleDismissal(loadDismissals(), imported, "constructor");
    expect(dismissedFindings(external, imported).has("constructor")).toBe(true);
    expect(dismissedFindings(external, scope).size).toBe(0);
  } finally {
    if (original) Object.defineProperty(globalThis, "localStorage", original);
    else Reflect.deleteProperty(globalThis, "localStorage");
  }
});
