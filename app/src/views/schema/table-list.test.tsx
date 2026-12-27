import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Finding } from "../../gen/Finding";
import type { Report } from "../../gen/Report";
import type { Severity } from "../../gen/Severity";
import type { TableStat } from "../../gen/TableStat";
import { partial } from "../../test/fixtures";
import { TableList } from "./TableList";
import { type TableCatalog, stepTable, tableCatalog, tableResults, tableSelection } from "./table-list";
import type { SchemaTables } from "./useSchemaTables";

function table(schema: string, name: string, total_bytes: number | null, rows: number | null = null) {
  return partial<TableStat>({ schema, name, total_bytes, rows, has_primary_key: true });
}

function catalogOf(tables: TableStat[], findings: Finding[] = []) {
  return tableCatalog(partial<Report>({ snapshot: { tables, server: { database_size_bytes: null } }, findings }));
}

function renderList(catalog: TableCatalog, query: string, selected: string, advising = false) {
  const results = tableResults(catalog, query, "size");
  const { visibleIndex } = tableSelection(catalog, results, selected);
  const tables = partial<SchemaTables>({ catalog, results, advising, activeKey: results.ordered[visibleIndex]?.key });
  return renderToStaticMarkup(<TableList tables={tables} searchRef={null} onCollapse={() => {}} onCompare={() => {}} />);
}

test("the largest matching schema comes first and keyboard movement follows the displayed groups", () => {
  const catalog = catalogOf([
    table("sales", "history", 20, 2), table("ops", "logs", 900), table("sales", "orders", 10, 5), table("audit", "access", 1),
  ]);
  const results = tableResults(catalog, "   ", "rows");
  expect(results.filtering).toBe(false);
  expect(results.ordered.map((row) => row.key)).toEqual(["sales.orders", "sales.history", "audit.access", "ops.logs"]);
  expect(stepTable(results, 0, -1)).toBe("sales.orders");
  expect(stepTable(results, 1, 1)).toBe("audit.access");
  expect(stepTable(results, 3, 1)).toBe("ops.logs");
  expect(tableResults(catalog, "", "size").ordered[0]?.key).toBe("sales.history");
  expect(tableResults(catalog, "log", "name").ordered.map((row) => row.key)).toEqual(["ops.logs"]);
});

test("tables of unknown size or row count come after the empty ones", () => {
  const catalog = catalogOf([
    table("sales", "unread", null, null), table("sales", "empty", 0, 0), table("sales", "orders", 10, 5), table("sales", "gone", null, 7),
  ]);
  const names = (sort: "size" | "rows") => tableResults(catalog, "", sort).ordered.map((row) => row.table.name);
  expect(names("size")).toEqual(["orders", "empty", "unread", "gone"]);
  expect(names("rows")).toEqual(["gone", "orders", "empty", "unread"]);
});

test("search prefers table names and highlights only visible characters of a qualified match", () => {
  const catalog = catalogOf([table("sales", "orders", 500), table("sales", "sales.orders", 5)]);
  const results = tableResults(catalog, "sales.or", "size");
  expect(results.ordered.map((row) => row.key)).toEqual(["sales.sales%2Eorders", "sales.orders"]);
  expect(results.ordered[0]?.hits).toEqual([0, 1, 2, 3, 4, 5, 6, 7]);
  expect(results.ordered[1]?.hits).toEqual([0, 1]);
  expect(tableResults(catalog, "sales.", "size").ordered[1]?.hits).toEqual([]);
});

test("finding count outranks severity, then larger tables break equal-severity ties", () => {
  function finding(name: string, severity: Severity) {
    return partial<Finding>({
      title: severity, severity, subject: { kind: "table" },
      facts: { catalog_refs: [{ kind: "table", schema: "sales", table: name }] },
    });
  }
  const catalog = catalogOf([
    table("sales", "orders", 10), table("sales", "customers", 20),
    table("sales", "items", 50), table("sales", "addresses", null),
  ], [
    finding("orders", "high"), finding("customers", "high"), finding("items", "medium"),
    finding("addresses", "low"), finding("addresses", "medium"),
  ]);
  const { ordered } = tableResults(catalog, "", "findings");
  expect(ordered.map((row) => row.table.name)).toEqual(["addresses", "customers", "orders", "items"]);
  expect(ordered[0]?.titles).toEqual(["low", "medium"]);
  expect(ordered[0]?.worst).toBe("medium");
});

test("a hidden selection keeps its detail while navigation uses only visible options", () => {
  const catalog = catalogOf([table("sales", "orders", 50), table("sales", "items", 10), table("sales", "item_types", 5)]);
  const results = tableResults(catalog, "item", "size");
  const hidden = tableSelection(catalog, results, "sales.orders");
  expect(hidden.current?.key).toBe("sales.orders");
  expect(hidden.visibleIndex).toBe(-1);
  expect(stepTable(results, hidden.visibleIndex, -1)).toBe("sales.items");
  expect(stepTable(results, hidden.visibleIndex, 1)).toBe("sales.item_types");
  const missing = tableSelection(catalog, results, "sales.removed");
  expect(missing.current?.key).toBe("sales.items");
  const empty = tableResults(catalog, "unrelated", "name");
  expect(tableSelection(catalog, empty, "sales.orders").current?.key).toBe("sales.orders");
  expect(tableSelection(catalog, empty, null).current).toBeUndefined();
  expect(stepTable(empty, -1, 1)).toBeUndefined();
});

test("the combobox references only a visible table or pinned advisor", () => {
  const catalog = catalogOf([table("sales", "orders", 50), table("sales", "items", 10)]);
  const advisor = renderList(catalog, "", "sales.orders", true);
  expect(advisor).toContain('aria-activedescendant="tl-advisor"');
  expect(advisor).toContain('id="tl-advisor"');
  expect(advisor.match(/aria-selected="true"/g)).toHaveLength(1);
  for (const html of [renderList(catalog, "item", "sales.orders"), renderList(catalog, "item", "sales.items", true)]) {
    expect(html).not.toContain("aria-activedescendant");
    expect(html).not.toContain('aria-selected="true"');
    expect(html).not.toContain("tl-advisor");
  }
  const visible = renderList(catalog, "item", "sales.items");
  expect(visible).toContain('aria-activedescendant="tl-sales.items"');
  expect(visible).toContain('id="tl-sales.items"');
  expect(visible).toContain("<mark>item</mark>s");
});
