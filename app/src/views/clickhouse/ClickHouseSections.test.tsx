import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { ClickHouseObservation } from "../../gen/ClickHouseObservation";
import { ClickHouseSections, type ClickHouseSection, clickhouseSections, remainingObservations } from "./ClickHouseSections";
import { CLICKHOUSE_OBSERVATION_SOURCES as sources } from "./observation-sources";

const observedAt = "2026-03-01T10:00:00Z";
const section: ClickHouseSection = {
  header: {
    id: "node-activity",
    title: { text: "<Fixture activity>" },
    provenance: { engine: "clickhouse", scan_id: "one", taken_at: observedAt },
    status: "collected",
    sources: [{ source: sources["activity-minute"], state: "collected" }],
    observed_rows: 0,
    unavailable_reasons: [],
    limitations: [],
  },
  body: {
    summary: null,
    values: [{ key: "queries", label: { text: "Queries" }, cell: { kind: "number", value: 0, unit: "count" } }],
    entries: [],
    tables: [],
    prose: [],
  },
};

test("a section for the current acquisition replaces only its legacy source", () => {
  const prior = { ...section, header: { ...section.header, provenance: { ...section.header.provenance, scan_id: "older" } } };
  const foreign = { ...section, header: { ...section.header, provenance: { ...section.header.provenance, engine: "sqlite" } } };
  const rows: ClickHouseObservation[] = [
    { kind: "activity-minute", observation: { node: "fixture", database: "orders", minute: 1n, running_queries: 0n, merges: 0n, mutations: 0n, replica_fetches: 0n } },
    { kind: "disk-space", observation: { node: "fixture", database: "orders", disk: "local", observed_us: 1n, available_bytes: 10n, total_bytes: 10n } },
  ];

  expect(clickhouseSections({})).toEqual([]);
  const selected = clickhouseSections({ sections: [prior, foreign, section] }, "one");
  expect(selected).toEqual([section]);
  expect(remainingObservations(rows, selected)).toEqual([rows[1]!]);
  expect(remainingObservations(rows, [])).toEqual(rows);
});

test("section rendering keeps measured zero and escapes observed text", () => {
  const markup = renderToStaticMarkup(<ClickHouseSections sections={[section]} />);
  expect(markup).toContain("&lt;Fixture activity&gt;");
  expect(markup).toContain("<dd>0</dd>");
});
