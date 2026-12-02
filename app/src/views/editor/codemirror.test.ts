import { expect, test } from "bun:test";
import { CompletionContext, type CompletionSource } from "@codemirror/autocomplete";
import { MariaSQL, MSSQL, MySQL, PostgreSQL, SQLite, StandardSQL } from "@codemirror/lang-sql";
import { language } from "@codemirror/language";
import { EditorState } from "@codemirror/state";
import type { Catalog } from "../../gen/Catalog";
import type { Engine } from "../../gen/Engine";
import { sqlLanguage } from "./codemirror";

async function labels(state: EditorState): Promise<string[]> {
  const cursor = state.doc.length;
  const context = new CompletionContext(state, cursor, true);
  const sources = state.languageDataAt<CompletionSource>("autocomplete", cursor);
  const results = await Promise.all(sources.map((source) => source(context)));
  return results.flatMap((result) => result?.options.map(({ label }) => label) ?? []);
}

test("CodeMirror keeps dialect and qualified completion behavior for each engine and product", async () => {
  const catalog: Catalog = {
    databases: [], truncated: false,
    tables: [{ schema: "sales", name: "orders", view: false, columns: [{ name: "order_id", data_type: "integer" }] }],
  };
  const cases = [
    ["mssql", "SQL Server", MSSQL],
    ["postgres", "PostgreSQL", PostgreSQL],
    ["postgres", "TimescaleDB 2.31", PostgreSQL],
    ["yugabyte", "YugabyteDB", PostgreSQL],
    ["mysql", "MySQL", MySQL],
    ["mysql", "MariaDB 11.8", MariaSQL],
    ["sqlite", "SQLite", SQLite],
    ["clickhouse", "ClickHouse", StandardSQL],
  ] as const;
  for (const [engine, product, dialect] of cases) {
    const extensions = sqlLanguage(engine, product, catalog, null);
    const member = EditorState.create({ doc: "SELECT orders.", extensions });
    expect(member.facet(language), product).toBe(dialect.language);
    expect(await labels(member), product).toEqual(["order_id"]);
    const unqualified = await labels(EditorState.create({ doc: "SELECT or", extensions }));
    expect(unqualified, product).toContain("orders");
    expect(unqualified, product).toContain("SELECT");
  }
});

test("an unregistered id can edit SQL and complete bare table names without a language", async () => {
  const engine = "unregistered" as Engine;
  const catalog: Catalog = {
    databases: [], truncated: false,
    tables: [
      { schema: "sales", name: "orders", view: false, columns: [] },
      { schema: "sales", name: "order details", view: false, columns: [] },
    ],
  };
  const extensions = sqlLanguage(engine, null, catalog, null);
  const state = EditorState.create({ doc: "SELECT * FROM or", extensions });
  expect(state.facet(language)).toBeNull();
  expect(await labels(state)).toEqual(["orders"]);
  expect(await labels(EditorState.create({ doc: "SELECT orders.", extensions }))).toEqual([]);
  expect(state.update({ changes: { from: state.doc.length, insert: "ders" } }).newDoc.toString()).toBe("SELECT * FROM orders");
});
