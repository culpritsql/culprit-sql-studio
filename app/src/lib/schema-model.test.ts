import { expect, test } from "bun:test";
import type { Finding } from "../gen/Finding";
import type { Report } from "../gen/Report";
import type { Snapshot } from "../gen/Snapshot";
import type { TableDdl } from "../gen/TableDdl";
import type { TableStat } from "../gen/TableStat";
import { catalogTableKey, nextColumnSort, referenceOf, relations, tableDdl, tableFindings, tableKey, tableLabel } from "./schema-model";
import nativeSnapshot from "../../../fixtures/yugabyte-demo.json";
import { t } from "./i18n";
import { tableSignalWarning } from "./health";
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
    partial<Report>({ snapshot, findings: [], summary: { foreign_key_indexes: keys.map((fk) => ({ schema: fk.schema, table: fk.table, name: fk.name, indexed })) } });
  check(relations(withVerdict(false), orders).outgoing.every((r) => r.indexed === false), "A missing index is the checks' verdict");
  check(relations(withVerdict(null), orders).outgoing.every((r) => r.indexed === null), "An unknown verdict stays unknown");
  check(relations(partial<Report>({ snapshot, findings: [], summary: { foreign_key_indexes: [] } }), orders).outgoing.every((r) => r.indexed === null), "No verdict is not a missing index");

  const ascending = nextColumnSort(null, "id");
  const descending = nextColumnSort(ascending, "id");
  check(ascending?.direction === "asc" && descending?.direction === "desc" && nextColumnSort(descending, "id") === null, "Sorting cycles through ascending, descending, then unsorted");
  check(nextColumnSort(descending, "other")?.direction === "asc", "A new column starts ascending");
});

test("DDL uses the exact catalog table even when a case sibling appears first", () => {
  const selected = { schema: "sales", name: "orders", definition: "CREATE TABLE orders (id int)" };
  const sibling = { schema: "sales", table: "Orders", original: true, items: [{ sql: 'CREATE TABLE "Orders" (other int);' }] };
  const otherSchema = { ...sibling, schema: "Sales", table: "orders" };
  const exact = { ...sibling, table: "orders", items: [{ sql: "CREATE TABLE orders (id integer);" }] };
  const ddl = (...entries: TableDdl[]) => tableDdl(partial<Report>({ summary: { table_ddls: entries } }), selected);
  expect(ddl(sibling, otherSchema, exact)).toBe(exact.items[0]!.sql);
  expect(ddl(exact, otherSchema, sibling)).toBe(exact.items[0]!.sql);
  expect(ddl(otherSchema, sibling)).toBe(selected.definition + ";");
});

test("foreign keys and their column links stay on the exact catalog endpoint", () => {
  const selected = partial<TableStat>({ schema: "sales", name: "orders" });
  const key = { schema: "sales", table: "orders", name: "buyer_fk", columns: ["Buyer"], ref_schema: "crm", ref_table: "customers", ref_columns: ["id"] };
  const incoming = { schema: "sales", table: "items", name: "order_fk", columns: ["order_id"], ref_schema: "sales", ref_table: "orders", ref_columns: ["id"] };
  const report = partial<Report>({
    findings: [],
    snapshot: {
      foreign_keys: [
        { ...key, schema: "Sales" }, { ...key, table: "Orders" }, key,
        { ...incoming, ref_schema: "Sales" }, { ...incoming, ref_table: "Orders" }, incoming,
      ],
    },
    summary: { foreign_key_indexes: [{ schema: key.schema, table: key.table, name: key.name, indexed: false }] },
  });
  const links = relations(report, selected);
  expect(links.outgoing).toEqual([{ fk: key, indexed: false, warn: false }]);
  expect(links.incoming).toEqual([incoming]);
  expect(referenceOf(links.outgoing, "Buyer")).toBe(key);
  expect(referenceOf(links.outgoing, "buyer")).toBeNull();
});

test("schema findings and warnings require one exact catalog owner independently of display text", () => {
  const selected = partial<TableStat>({ schema: "sales.eu", name: "orders" });
  const owner = { schema: selected.schema, table: selected.name };
  const sibling = { schema: "sales", table: "eu.orders" };
  const facts = partial<NonNullable<Finding["facts"]>>({});
  const finding = partial<Finding>({
    subject: { kind: "index", name: "sales.eu.orders.by_id" },
    actionability: "needs-attention",
    severity: "high",
    facts,
  });
  const report = partial<Report>({ findings: [finding] });
  const expectLinked = (linked: boolean) => {
    expect(tableFindings(report, selected)).toEqual(linked ? [finding] : []);
    expect(tableSignalWarning(report, selected, () => true)).toBe(linked);
  };
  expectLinked(false);
  facts.catalog_refs = [{ kind: "table", ...sibling }];
  expectLinked(false);
  facts.catalog_refs = [{ kind: "table", ...owner, table: "Orders" }];
  expectLinked(false);
  facts.catalog_refs = [{ kind: "index", ...owner, index: "by_id" }, { kind: "table", ...sibling }];
  expectLinked(false);
  facts.catalog_refs.reverse();
  expectLinked(false);
  finding.subject.name = "renamed display";
  facts.catalog_refs = [{ kind: "index", ...owner, index: "by_id" }, { kind: "column", ...owner, column: "id" }];
  expectLinked(true);
  finding.subject.kind = "table";
  expectLinked(true);
  finding.subject.kind = "query";
  expectLinked(false);
  expect(report.findings).toEqual([finding]);
});

test("foreign-key findings link to their proven child table even with a supporting parent ref and in reversed order", () => {
  const child = partial<TableStat>({ schema: "main", name: 'orders."2026"' });
  const parent = partial<TableStat>({ schema: "main", name: "Customers" });
  const facts = partial<NonNullable<Finding["facts"]>>({
    refine_role: "unindexed-foreign-key",
    catalog_refs: [
      { kind: "table", schema: child.schema, table: child.name },
      { kind: "foreign-key", schema: child.schema, table: child.name, name: "orders_fk_0" },
      { kind: "column", schema: child.schema, table: child.name, column: "customer_id" },
      { kind: "table", schema: parent.schema, table: parent.name },
    ],
  });
  const finding = partial<Finding>({
    subject: { kind: "table", name: "renamed.display.ignored" },
    actionability: "needs-attention",
    severity: "high",
    facts,
  });
  const report = partial<Report>({
    snapshot: { tables: [child, parent] },
    findings: [finding],
  });

  for (const order of ["forward", "reverse"] as const) {
    if (order === "reverse") {
      facts.catalog_refs!.reverse();
      report.snapshot.tables.reverse();
    }
    expect(tableFindings(report, child)).toEqual([finding]);
    expect(tableSignalWarning(report, child, () => true)).toBe(true);
    expect(tableFindings(report, parent)).toEqual([]);
    expect(tableSignalWarning(report, parent, () => true)).toBe(false);
  }

  // Two foreign-key refs or missing child table ref cannot claim a single child owner.
  facts.catalog_refs = [
    { kind: "table", schema: child.schema, table: child.name },
    { kind: "foreign-key", schema: child.schema, table: child.name, name: "fk_a" },
    { kind: "foreign-key", schema: parent.schema, table: parent.name, name: "fk_b" },
  ];
  expect(tableFindings(report, child)).toEqual([]);
  facts.catalog_refs.reverse();
  expect(tableFindings(report, child)).toEqual([]);

  // Missing catalog context or duplicate catalog table entries withhold links in either order.
  facts.catalog_refs = [{ kind: "table", schema: child.schema, table: child.name }];
  report.snapshot.tables = [];
  expect(tableFindings(report, child)).toEqual([]);
  expect(tableSignalWarning(report, child, () => true)).toBe(false);
  report.snapshot.tables = [child, { ...child }];
  expect(tableFindings(report, child)).toEqual([]);
  expect(tableSignalWarning(report, child, () => true)).toBe(false);
});

test("catalogTableKey, referenceOf, relations and tableDdl reject missing, multi-table and duplicate rows regardless of order", () => {
  const mainOrders = partial<TableStat>({ schema: "main", name: 'orders."2026"', definition: "CREATE TABLE fallback (id int)" });
  const tempOrders = partial<TableStat>({ schema: "temp", name: 'orders."2026"' });

  // Unique table across duplicate schemas resolves exact schema; missing or colliding entries return null.
  for (const tables of [[mainOrders, tempOrders], [tempOrders, mainOrders]]) {
    expect(catalogTableKey(tables, "main", 'orders."2026"')).toBe(tableKey(mainOrders));
    expect(catalogTableKey(tables, "temp", 'orders."2026"')).toBe(tableKey(tempOrders));
    expect(catalogTableKey(tables, "main", 'ORDERS."2026"')).toBeNull();
    expect(catalogTableKey(tables, "aux", 'orders."2026"')).toBeNull();
  }
  expect(catalogTableKey([], "main", 'orders."2026"')).toBeNull();
  expect(catalogTableKey([mainOrders, { ...mainOrders }], "main", 'orders."2026"')).toBeNull();

  // A column participating in multiple single-column foreign keys (multi-table reference) stays unlinked in either order.
  const fkA = { schema: "main", table: "items", name: "fk_a", columns: ["ref_id"], ref_schema: "main", ref_table: "parent_a", ref_columns: ["id"] };
  const fkB = { schema: "main", table: "items", name: "fk_b", columns: ["ref_id"], ref_schema: "main", ref_table: "parent_b", ref_columns: ["id"] };
  expect(referenceOf([{ fk: fkA, indexed: true, warn: false }, { fk: fkB, indexed: true, warn: false }], "ref_id")).toBeNull();
  expect(referenceOf([{ fk: fkB, indexed: true, warn: false }, { fk: fkA, indexed: true, warn: false }], "ref_id")).toBeNull();

  // Conflicting duplicate DDL or foreign-key index verdicts never depend on first-match-wins.
  const ddlA: TableDdl = { schema: mainOrders.schema, table: mainOrders.name, original: true, items: [{ sql: "CREATE TABLE a (id int);" }] };
  const ddlB: TableDdl = { schema: mainOrders.schema, table: mainOrders.name, original: true, items: [{ sql: "CREATE TABLE b (id int);" }] };
  expect(tableDdl(partial<Report>({ summary: { table_ddls: [ddlA, ddlB] } }), mainOrders)).toBe("CREATE TABLE fallback (id int);");
  expect(tableDdl(partial<Report>({ summary: { table_ddls: [ddlB, ddlA] } }), mainOrders)).toBe("CREATE TABLE fallback (id int);");

  const items = partial<TableStat>({ schema: "main", name: "items" });
  const verdictA = { schema: "main", table: "items", name: "fk_a", indexed: true };
  const verdictB = { schema: "main", table: "items", name: "fk_a", indexed: false };
  for (const verdicts of [[verdictA, verdictB], [verdictB, verdictA]]) {
    const rels = relations(
      partial<Report>({ findings: [], snapshot: { foreign_keys: [fkA] }, summary: { foreign_key_indexes: verdicts } }),
      items,
    );
    expect(rels.outgoing[0]!.indexed).toBeNull();
  }
});
