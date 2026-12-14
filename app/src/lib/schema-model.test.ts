import { expect, test } from "bun:test";
import type { Report } from "../gen/Report";
import type { Snapshot } from "../gen/Snapshot";
import type { TableDdl } from "../gen/TableDdl";
import type { TableStat } from "../gen/TableStat";
import { nextColumnSort, relations, tableDdl, tableKey, tableLabel } from "./schema-model";
import nativeSnapshot from "../../../fixtures/yugabyte-demo.json";
import { t } from "./i18n";
import { fromRust, partial } from "../test/fixtures";

const check = (condition: boolean, message: string) => { if (!condition) throw new Error(message); };
const table = { schema: "main", name: "search", kind: "virtual", definition: "CREATE VIRTUAL TABLE search USING fts5(title, tokenize = 'unicode61')" } as TableStat;

test("schema selection keeps dotted catalog components distinct from the label used for search", () => {
  const first = { schema: "a.b", name: "c" };
  const second = { schema: "a", name: "b.c" };
  expect(tableLabel(first)).toBe("a.b.c");
  expect(tableLabel(second)).toBe(tableLabel(first));
  expect(tableKey(first)).not.toBe(tableKey(second));
  expect(tableKey(first)).not.toBe(tableKey({ schema: "a%2Eb", name: "c" }));
  expect(tableKey({ schema: "shop", name: "orders" })).toBe("shop.orders");
  expect(tableKey({ schema: "a", name: "many words" })).not.toContain(" ");
});

test("Schema DDL renders Rust-built Summary.table_ddls items and localized notes without a frontend SQL dialect", () => {
  const ddls: TableDdl[] = [
    {
      schema: "public",
      table: "orders",
      original: false,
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

test("Schema preserves foreign-key verdicts and sort transitions", () => {
  // Whether an index serves a foreign key is the checks' verdict (Summary.foreign_key_indexes), unknown stays unknown.
  const snapshot = fromRust<Snapshot>(nativeSnapshot);
  const orders = snapshot.tables.find((table) => table.name === "orders")!;
  const keys = snapshot.foreign_keys.filter((fk) => fk.table === orders.name);
  const withVerdict = (indexed: boolean | null) =>
    partial<Report>({ snapshot, summary: { foreign_key_indexes: keys.map((fk) => ({ schema: fk.schema, table: fk.table, name: fk.name, indexed })) } });
  check(relations(withVerdict(false), orders).outgoing.every((r) => r.indexed === false), "A missing index is the checks' verdict");
  check(relations(withVerdict(null), orders).outgoing.every((r) => r.indexed === null), "An unknown verdict stays unknown");
  check(relations(partial<Report>({ snapshot, summary: { foreign_key_indexes: [] } }), orders).outgoing.every((r) => r.indexed === null), "No verdict is not a missing index");

  const ascending = nextColumnSort(null, "id");
  const descending = nextColumnSort(ascending, "id");
  check(ascending?.direction === "asc" && descending?.direction === "desc" && nextColumnSort(descending, "id") === null, "Sorting cycles through ascending, descending, then unsorted");
  check(nextColumnSort(descending, "other")?.direction === "asc", "A new column starts ascending");
});
