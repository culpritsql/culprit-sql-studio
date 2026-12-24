import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Engine } from "../gen/Engine";
import type { SourceState } from "../gen/SourceState";
import type { TableStat } from "../gen/TableStat";
import type { Report } from "../gen/Report";
import { fromRust, partial } from "../test/fixtures";
import demo from "../../../fixtures/demo/mssql-demo.report.json";
import { Header } from "../views/schema-table/Header";
import { StorageConfiguration } from "../views/mssql/StorageConfiguration";
import { t } from "./i18n";

function table(memory: boolean | null, code: number | null, description: string | null): TableStat {
  return partial<TableStat>({ native: { engine: "mssql", facts: { storage_configuration: {
    memory_optimized: memory, durability: code, durability_desc: description,
  } } } });
}
function render(value: TableStat, sourceState: SourceState | null = "collected", engine: Engine = "mssql"): string {
  return renderToStaticMarkup(<StorageConfiguration engine={engine} table={value} sourceState={sourceState} />);
}

test("a memory-optimized table carries a folded tag with exact native durability values and no health badge", () => {
  for (const [code, description, label] of [[0, "SCHEMA_AND_DATA", "ui.table_tags.memory_optimized"], [1, "SCHEMA_ONLY", "ui.table_tags.memory_optimized_schema_only"]] as const) {
    const html = render(table(true, code, description));
    expect(html).toContain("<details"); expect(html).not.toContain(" open=");
    expect(html).toContain(t(label));
    expect(html).toContain(`<dd>${t("ui.common.yes")}</dd>`);
    expect(html).toContain(`<dd>${code}</dd>`);
    expect(html).toContain(`<code>${description}</code>`);
    expect(html).toContain(t("view.table_storage.qualification"));
    expect(html).not.toContain('class="sev');
  }
});

test("ordinary or unknown storage carries no tag, and native NULL durability stays unknown", () => {
  expect(render(table(false, 0, "SCHEMA_AND_DATA"))).toBe("");
  expect(render(table(null, null, null))).toBe("");
  const html = render(table(true, null, null));
  expect(Array.from(html.match(/<dd>[^<]*<\/dd>/g) ?? [])).toEqual([`<dd>${t("ui.common.yes")}</dd>`, ...Array(2).fill(`<dd>${t("ui.indexes.columnstore.native_null")}</dd>`)]);
});

test("source refusal withholds settings while partial and unknown scope keep their original qualification", () => {
  const value = table(true, 1, "SCHEMA_ONLY");
  for (const state of ["unavailable", "not-applicable", "empty"] as const) expect(render(value, state)).toBe("");
  expect(render(value, "partial")).toContain(t("view.table_catalog.partial"));
  expect(render(value, null)).toContain(t("view.table_catalog.unknown_source"));
  expect(render(value, "collected", "postgres")).toBe("");
  expect(render(partial<TableStat>({ native: { engine: "mssql", facts: {} } }))).toBe("");
});

test("native description is bounded escaped text including control characters", () => {
  const html = render(table(true, null, "<script>\n\u001b[31m" + "界".repeat(100)));
  expect(html).toContain("&lt;script&gt;"); expect(html).not.toContain("<script>");
  expect(html).not.toContain("\u001b"); expect(html).not.toContain("界".repeat(61));
});


test("the header names an unmeasured size as unknown and draws no split for it", () => {
  const report = fromRust<Report>(demo);
  const selected = { ...report.snapshot.tables[0]!, total_bytes: null };
  const header = (sizes: Partial<TableStat>) => renderToStaticMarkup(<Header report={report} table={{ ...selected, ...sizes }} findings={[]} />);
  const both = header({ data_bytes: 3072, index_bytes: 1024 });
  expect(both).toContain('<div class="v">4.0 KB</div>');
  expect(both).toContain("3.0 KB data · 1.0 KB indexes");
  expect(both).toContain("td-split-bar");
  const one = header({ data_bytes: 3072, index_bytes: null });
  expect(one).toContain('<div class="v">—</div>');
  expect(one).toContain("3.0 KB data · — indexes");
  expect(one).not.toContain("td-split-bar");
  expect(header({ data_bytes: 3072, index_bytes: null, total_bytes: 4096 })).toContain('<div class="v">4.0 KB</div>');
  expect(header({ data_bytes: null, index_bytes: null })).not.toContain("td-split");
});

test("the existing table header exposes its captured child and never borrows another table’s configuration", () => {
  const report = fromRust<Report>(demo);
  const selected = report.snapshot.tables[0]!;
  selected.native = table(true, 1, "SCHEMA_ONLY").native;
  const html = renderToStaticMarkup(<Header report={report} table={selected} findings={[]} />);
  expect(html).toContain(t("view.table_storage.title"));
  expect(html).toContain("<code>SCHEMA_ONLY</code>");
  const other = { ...selected, name: "IndependentTable", native: undefined };
  expect(renderToStaticMarkup(<Header report={report} table={other} findings={[]} />)).not.toContain(t("view.table_storage.title"));
});
