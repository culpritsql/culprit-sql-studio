import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Engine } from "../../gen/Engine";
import type { Report } from "../../gen/Report";
import type { TableStat } from "../../gen/TableStat";
import { partial } from "../../test/fixtures";
import { Header } from "./Header";

function header(engine: Engine, table: TableStat) {
  const report = partial<Report>({
    findings: [],
    sections: [],
    snapshot: { server: { engine }, statistics: [], constraints: [], indexes: [] },
  });
  return renderToStaticMarkup(<Header report={report} table={table} findings={[]} />);
}

const series = partial<TableStat>({
  schema: "sales",
  name: "totals",
  kind: "hypertable",
  has_primary_key: true,
  rows: 35,
  native: {
    engine: "postgres",
    facts: {
      chunks: 21,
      compressed_chunks: 0,
      dimensions: ["created_at"],
      chunk_details: Array.from({ length: 21 }, (_, index) => ({
        schema: "internal", name: `part_${index}`, compressed: false, rows: 0, total_bytes: 0,
      })),
    },
  },
});

test("the admitted table owner selects the badge, row counts and native storage details together", () => {
  const postgres = header("postgres", series);
  expect(postgres).toContain('<span class="tag">Hypertable</span>');
  expect(Array.from(postgres.matchAll(/<div class="l">([^<]+)<\/div>/g), (match) => match[1]).slice(0, 3))
    .toEqual(["Rows", "Chunks", "Size"]);
  expect(postgres).toContain("0 in columnstore");
  expect(postgres).toContain("Managed chunks · created_at");
  expect(postgres).toContain("internal.part_19");
  expect(postgres).not.toContain("internal.part_20");
  expect(postgres).toContain("Show 20 more (1 remaining)");
  expect(postgres).not.toContain("DocDB tablets");

  const yugabyte = header("yugabyte", partial<TableStat>({
    ...series, native: { engine: "yugabyte", facts: { tablets: 0, hash_key_columns: null, colocated: true } },
  }));
  expect(yugabyte).toContain("DocDB tablets");
  expect(yugabyte).not.toContain("Hypertable");
  expect(yugabyte).not.toContain("Chunks");
  expect(yugabyte).not.toContain("internal.part_");
  expect(yugabyte).not.toContain("td-chunks");
});

test("a hypertable may have a measured zero and no chunk detail, or a label alone", () => {
  const unread = partial<TableStat>({
    ...series,
    native: { engine: "postgres", facts: { chunks: 0, compressed_chunks: null, dimensions: [], chunk_details: null } },
  });
  const result = header("postgres", unread);
  expect(result).toContain('<div class="l">Chunks</div><div class="v">0</div>');
  expect(result).toContain("Chunk details could not be read");
  expect(result).not.toContain("in columnstore");
  const labelOnly = header("postgres", { ...series, native: undefined });
  expect(labelOnly).toContain("Hypertable");
  expect(labelOnly).not.toContain("Chunks");
  expect(labelOnly).not.toContain("td-chunks");
});

test("the writes add up only when every counter was read, and an unread one is named", () => {
  const writes = (inserts: number | null, updates: number | null, deletes: number | null) =>
    header("postgres", partial<TableStat>({ schema: "sales", name: "orders", kind: "table", has_primary_key: true, inserts, updates, deletes }))
      .match(/<div class="l">Writes<\/div><div class="v">([^<]*)<\/div>(.*?)<\/div>/)?.slice(1).map((part) => part.replace(/<[^>]*>/g, ""));
  expect(writes(5, 3, 2)).toEqual(["10", "5 ins · 3 upd · 2 del"]);
  expect(writes(5, null, 2)).toEqual(["—", "5 ins · — upd · 2 del"]);
  expect(writes(0, null, null)).toEqual(["—", "0 ins · — upd · — del"]);
  expect(writes(0, 0, 0)).toBeUndefined();
  expect(writes(null, null, null)).toBeUndefined();
});
