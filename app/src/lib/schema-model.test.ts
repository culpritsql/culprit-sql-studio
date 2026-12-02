import { expect, test } from "bun:test";
import type { Engine } from "../gen/Engine";
import type { Report } from "../gen/Report";
import type { Snapshot } from "../gen/Snapshot";
import type { TableDdl } from "../gen/TableDdl";
import type { TableStat } from "../gen/TableStat";
import { nextColumnSort, previewSql, relations, tableDdl } from "./schema-model";
import { ENGINES } from "./engines";
import nativeSnapshot from "../../../fixtures/yugabyte-demo.json";
import { t } from "./i18n";
import { fromRust, partial } from "../test/fixtures";

const check = (condition: boolean, message: string) => { if (!condition) throw new Error(message); };
const table = { schema: "main", name: "search", kind: "virtual", definition: "CREATE VIRTUAL TABLE search USING fts5(title, tokenize = 'unicode61')" } as TableStat;

test("Schema DDL renders Rust-built Summary.table_ddls items and localized notes without a frontend SQL dialect", () => {
  const ddls: TableDdl[] = [
    {
      schema: "public",
      table: "orders",
      original: false,
      text: "",
      items: [
        { note: { kind: "catalog", key: "ui.schema_model.logical_ysql", arguments: {} } },
        { sql: 'CREATE TABLE "public"."orders" (\n  "id" bigint NOT NULL,\n  CONSTRAINT "orders_pkey" PRIMARY KEY ("id" ASC)\n) WITH (colocation = false) SPLIT INTO 3 TABLETS;' },
        { note: { kind: "catalog", key: "ui.schema_model.index_definition_missing", arguments: { index: { kind: "text", value: '"orders_customer_idx"' } } } },
      ],
    },
    {
      schema: "default",
      table: "events",
      original: false,
      text: "",
      items: [{ note: { kind: "catalog", key: "provider.clickhouse.ddl", arguments: {} } }],
    },
  ];
  const report = partial<Report>({ summary: { table_ddls: ddls, foreign_key_indexes: [] } });
  const ysql = tableDdl(report, { schema: "public", name: "orders", definition: null });
  check(ysql.startsWith(`-- ${t("ui.schema_model.logical_ysql").split("\n")[0]}`), "Catalog notes render as SQL comments");
  check(ysql.includes('PRIMARY KEY ("id" ASC)'), "Rust-built SQL blocks pass through verbatim");
  check(ysql.includes('"orders_customer_idx"'), "Message arguments interpolate into localized DDL notes");
  const clickhouse = tableDdl(report, { schema: "default", name: "events", definition: null });
  check(clickhouse.includes(t("provider.clickhouse.ddl").split("\n")[0]!), "ClickHouse DDL note renders from bundled catalog");
  const fallback = partial<Report>({ summary: { foreign_key_indexes: [] } });
  check(tableDdl(fallback, table) === `${table.definition};`, "Partial test fixtures without table_ddls preserve captured definition");
});

test("Table previews preserve catalog names, foreign-key verdicts and sort transitions", () => {
  // Whether an index serves a foreign key is the checks' verdict (Summary.foreign_key_indexes), unknown stays unknown.
  const snapshot = fromRust<Snapshot>(nativeSnapshot);
  const orders = snapshot.tables.find((table) => table.name === "orders")!;
  const keys = snapshot.foreign_keys.filter((fk) => fk.table === orders.name);
  const withVerdict = (indexed: boolean | null) =>
    partial<Report>({ snapshot, summary: { foreign_key_indexes: keys.map((fk) => ({ schema: fk.schema, table: fk.table, name: fk.name, indexed })) } });
  check(relations(withVerdict(false), orders).outgoing.every((r) => r.indexed === false), "A missing index is the checks' verdict");
  check(relations(withVerdict(null), orders).outgoing.every((r) => r.indexed === null), "An unknown verdict stays unknown");
  check(relations(partial<Report>({ snapshot, summary: { foreign_key_indexes: [] } }), orders).outgoing.every((r) => r.indexed === null), "No verdict is not a missing index");

  for (const engine of ENGINES) {
    const query = previewSql(engine, { schema: " schema ", name: " table " }, 1000, { filter: null, order: { column: " key ", direction: "asc" } });
    for (const identifier of [" schema ", " table ", " key "]) check(query.includes(identifier), "Preview SQL must preserve catalog identifiers verbatim");
  }
  const ascending = nextColumnSort(null, "id");
  const descending = nextColumnSort(ascending, "id");
  check(ascending?.direction === "asc" && descending?.direction === "desc" && nextColumnSort(descending, "id") === null, "Sorting cycles through ascending, descending, then unsorted");
  check(nextColumnSort(descending, "other")?.direction === "asc", "A new column starts ascending");
});

test("table previews preserve the exact identifier escaping and limit placement for every product", () => {
  const name = 'odd`"\\]name';
  const doubleQuoted = '"odd`""\\]name"';
  const backtickQuoted = '`odd``"\\]name`';
  const cases = [
    ["SQL Server", "mssql", "[dbo]", '[odd`"\\]]name]', "SELECT TOP (3)", ""],
    ["PostgreSQL", "postgres", '"dbo"', doubleQuoted, "SELECT", " LIMIT 3"],
    ["TimescaleDB", "postgres", '"dbo"', doubleQuoted, "SELECT", " LIMIT 3"],
    ["YugabyteDB", "yugabyte", '"dbo"', doubleQuoted, "SELECT", " LIMIT 3"],
    ["MySQL", "mysql", "`dbo`", backtickQuoted, "SELECT", " LIMIT 3"],
    ["MariaDB", "mysql", "`dbo`", backtickQuoted, "SELECT", " LIMIT 3"],
    ["SQLite", "sqlite", '"dbo"', doubleQuoted, "SELECT", " LIMIT 3"],
    ["ClickHouse", "clickhouse", "`dbo`", '`odd\\`"\\\\]name`', "SELECT", " LIMIT 3"],
  ] as const;
  for (const [product, engine, schema, ident, select, limit] of cases) {
    expect(previewSql(engine, { schema: "dbo", name }, 3, {
      filter: "order_id > 1 -- note", order: { column: name, direction: "desc" },
    }), product).toBe(`${select} * FROM ${schema}.${ident} WHERE (\norder_id > 1 -- note\n) ORDER BY ${ident} DESC${limit}`);
  }
});

test("a table preview for an unregistered id currently has no quoting policy", () => {
  // Landing 1: leave the draft editable and withhold a dialect-dependent preview when the profile is unavailable.
  expect(() => previewSql("unregistered" as Engine, { schema: "sales", name: "orders" }, 3)).toThrow(TypeError);
});
