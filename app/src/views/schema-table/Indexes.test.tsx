import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Engine } from "../../gen/Engine";
import type { IndexStat } from "../../gen/IndexStat";
import type { Report } from "../../gen/Report";
import type { TableStat } from "../../gen/TableStat";
import { partial } from "../../test/fixtures";
import { Indexes } from "./Indexes";

test("inline key details keep their position and only the owner renders the placement", () => {
  const table = partial<TableStat>({ schema: "sales", name: "orders" });
  const index = partial<IndexStat>({
    schema: table.schema, table: table.name, name: "orders_by_customer", columns: ["customer_id", "id"],
    include: ["total"], filter: "active", docdb: { hash_columns: ["customer_id"], tablets: 0 },
  });
  const keys = (engine: Engine) => {
    const report = partial<Report>({ sections: [], snapshot: { server: { engine } }, summary: { index_notes: [] } });
    return renderToStaticMarkup(<Indexes report={report} table={table} indexes={[index]} />)
      .match(/<td class="ix-keys mono">(.*?)<\/td>/s)?.[1];
  };
  const columns = '<span class="ix-key-list" title="customer_id, id">customer_id, id</span>';
  const includedAndFilter = '<div class="muted" title="INCLUDE (total)">+ total</div><div class="muted" title="active">where active</div>';
  expect(keys("yugabyte")).toBe(`${columns}<div class="muted">HASH (customer_id) · 0 tablets</div>${includedAndFilter}`);
  expect(keys("sqlite")).toBe(columns + includedAndFilter);
  index.docdb = { hash_columns: [], tablets: null };
  expect(keys("yugabyte")).toBe(`${columns}<div class="muted">range sharded</div>${includedAndFilter}`);
});
