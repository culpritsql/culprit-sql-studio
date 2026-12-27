import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Engine } from "../../gen/Engine";
import type { IndexStat } from "../../gen/IndexStat";
import type { Report } from "../../gen/Report";
import type { TableStat } from "../../gen/TableStat";
import { t } from "../../lib/i18n";
import { partial } from "../../test/fixtures";
import { Indexes } from "./Indexes";

test("inline key details keep their position and only the owner renders the placement", () => {
  const table = partial<TableStat>({ schema: "sales", name: "orders" });
  const index = partial<IndexStat>({
    schema: table.schema, table: table.name, name: "orders_by_customer", columns: ["customer_id", "id"],
    include: ["total"], filter: "active", native: { engine: "yugabyte", facts: { hash_columns: ["customer_id"], tablets: 0 } },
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
  index.native = { engine: "yugabyte", facts: { hash_columns: [], tablets: null } };
  expect(keys("yugabyte")).toBe(`${columns}<div class="muted">range sharded</div>${includedAndFilter}`);
});

test("the index panel counts plans but shows uses only for the exact recorded catalog index", () => {
  const table = partial<TableStat>({ schema: "sales.eu", name: "orders" });
  const index = partial<IndexStat>({ schema: table.schema, table: table.name, name: "by_id", columns: ["id"], include: [], reads: 0 });
  const plan = {
    get root(): never {
      throw new Error("plan display fields cannot supply index evidence");
    },
  };
  const query = { id: "q", text: "select 1", plan };
  const report = partial<Report>({
    sections: [],
    snapshot: { server: { engine: "sqlite" }, workload: { queries: [query] } },
    summary: { index_notes: [] },
  });
  const render = () => renderToStaticMarkup(<Indexes report={report} table={table} indexes={[index]} />);
  const use = { schema: table.schema, table: table.name, index: index.name, query_id: query.id, ops: ["Seek"] };
  expect(render()).toContain(t("ui.indexes.no_query"));
  report.summary.index_usage = [{ ...use, schema: "sales", table: "eu.orders" }];
  expect(render()).toContain(t("ui.indexes.no_query"));
  report.summary.index_usage = [use];
  expect(render()).toContain(t("ui.indexes.used_by_title", { n: 1, count: "1", index: index.name }));
});

test("an index no captured plan uses says whether its reads are known", () => {
  const table = partial<TableStat>({ schema: "sales", name: "orders" });
  const report = partial<Report>({
    sections: [],
    snapshot: { server: { engine: "sqlite" }, workload: { queries: [{ id: "q", text: "select 1", plan: {} }] } },
    summary: { index_notes: [] },
  });
  const used = (reads: number | null) => {
    const index = partial<IndexStat>({ schema: table.schema, table: table.name, name: "by_id", columns: ["id"], include: [], reads });
    const [, title, text] = renderToStaticMarkup(<Indexes report={report} table={table} indexes={[index]} />)
      .match(/<td class="ix-used"><span class="muted" title="([^"]*)">([^<]*)</)!;
    return [title!.replaceAll("&#x27;", "'"), text!];
  };
  const args = { n: 1, count: "1" };
  expect(used(null)).toEqual([t("ui.indexes.unused_unmeasured_title", args), t("ui.indexes.unmeasured")]);
  expect(used(0)).toEqual([t("ui.indexes.unused_title", args), t("ui.indexes.no_query")]);
  expect(used(1)).toEqual([t("ui.indexes.unused_title", args), t("ui.indexes.lighter_queries")]);
});
