import { test } from "bun:test";
import type { DatabaseProduct } from "../gen/DatabaseProduct";
import type { Engine } from "../gen/Engine";
import type { EngineFacts } from "../gen/EngineFacts";
import engines from "../gen/engines.json";
import * as languages from "@codemirror/lang-sql";
import { productUi } from "../views/engine-registry";
import { planEngineName } from "@culpritsql/plan-viewer";
import { databaseProduct, engineLabel, serverName } from "./engines";

test("Product identity: every product, defaults, plan labels and provider boundaries", () => {
  function check(ok: boolean, message: string) {
    if (!ok) throw new Error(message);
  }

  const seen = new Set<DatabaseProduct>();
  for (const [key, facts] of Object.entries(engines as Record<Engine, EngineFacts>)) {
    const engine = key as Engine;
    check(databaseProduct(engine) === facts.products[0]!.id, `${engine}: missing default product`);
    check(serverName(engine) === engineLabel(engine), `${engine}: inconsistent default label`);
    for (const product of facts.products) {
      check(!seen.has(product.id), `${product.id}: duplicate product identity`);
      seen.add(product.id);
      const recorded = `${product.prefix ?? product.label} 2026.1`;
      check(databaseProduct(engine, recorded) === product.id, `${recorded}: wrong identity`);
      check(serverName(engine, recorded) === product.label, `${recorded}: wrong label`);
      const plan = { engine, facts: { flavor: product.prefix ?? product.label }, props: { flavor: "untrusted display text" } };
      check(planEngineName(plan) === product.label, `${recorded}: wrong plan label`);
    }
  }
  const displayOnly = { engine: "mysql" as const, facts: {}, props: { flavor: "MariaDB" } };
  check(planEngineName(displayOnly) === serverName("mysql"), "A display property cannot select a product");
  check(databaseProduct("postgres", "MariaDB 11.8") === "postgres", "Product recognition must stay within its provider");
  check(databaseProduct("mysql", "TimescaleDB 2.31") === "mysql", "An extension cannot select another provider");
  check(productUi("mysql", "MariaDB 11.8")?.editor(languages) === languages.MariaSQL, "MariaDB must retain its editor");
  check(productUi("postgres", "MariaDB 11.8")?.editor(languages) === languages.PostgreSQL, "MariaDB dialect must not cross providers");
});
