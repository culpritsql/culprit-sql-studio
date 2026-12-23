import { expect, test } from "bun:test";
import { renderToStaticMarkup } from "react-dom/server";
import type { Engine } from "../gen/Engine";
import type { Finding } from "../gen/Finding";
import type { IndexStat } from "../gen/IndexStat";
import type { Report } from "../gen/Report";
import type { TableStat } from "../gen/TableStat";
import { partial } from "../test/fixtures";
import { seventh, withSeventhProfile } from "../test/seventh-engine";
import { SignalEvidence, TableSignalFacts } from "./report-evidence";

const table = partial<TableStat>({ schema: "sales", name: "orders" });
const index = partial<IndexStat>({
  schema: table.schema, table: table.name, name: "orders_by_id", columns: ["id"],
  native: { engine: "mssql", facts: { contention: {
    row_lock_wait_ms: 200, row_lock_waits: 2, page_lock_wait_ms: 0, page_lock_waits: 0,
    page_latch_wait_ms: 1_000, page_latch_waits: 1, sequential_key: true, lock_escalations: 3,
  } } },
});

const member = { kind: "index", schema: index.schema, table: index.table, index: index.name } as const;

function reportFor(engine: Engine, product?: string): Report {
  return partial<Report>({
    sections: [],
    findings: [],
    snapshot: {
      server: { engine, product },
      constraints: [{ schema: table.schema, table: table.name, name: "orders_total" }],
      indexes: [index, { ...index, schema: "other", name: "other_index" }],
      histograms: null,
    },
  });
}

function labels(markup: string): string[] {
  return Array.from(markup.matchAll(/<div class="l">([^<]+)<\/div>/g), (match) => match[1]!);
}

test("native table facts keep their positions relative to shared constraint status", () => {
  const ysql = partial<TableStat>({ ...table, native: { engine: "yugabyte", facts: { tablets: 0, hash_key_columns: null, colocated: true } } });
  const placement = renderToStaticMarkup(<TableSignalFacts report={reportFor("yugabyte")} table={ysql} />);
  expect(labels(placement)).toEqual(["DocDB tablets", "Sharding", "Validation deferred"]);
  expect(placement).toContain('<div class="v">0</div>');
  expect(placement).toContain('<div class="v">unknown</div>');

  const heap = partial<TableStat>({ ...table, updates: 100, data_bytes: 4096, storage: { hot_updates: 0, new_page_updates: 0, bloat_bytes: 1024, fillfactor: null } });
  for (const product of ["PostgreSQL", "TimescaleDB"]) {
    const markup = renderToStaticMarkup(<TableSignalFacts report={reportFor("postgres", product)} table={heap} />);
    expect(labels(markup)).toEqual(["HOT updates", "Empty space", "Not validated"]);
    expect(markup).toContain("fillfactor 100 · 0 moved to a new page");
  }
  const quiet = renderToStaticMarkup(<TableSignalFacts report={reportFor("postgres")} table={{ ...heap, updates: 99 }} />);
  expect(labels(quiet)).toEqual(["Empty space", "Not validated"]);
  expect(quiet).toContain("25% of the table, estimated");
  const unmeasured = renderToStaticMarkup(<TableSignalFacts report={reportFor("postgres")} table={{ ...heap, updates: 99, data_bytes: null }} />);
  expect(labels(unmeasured)).toEqual(["Empty space", "Not validated"]);
  expect(unmeasured).not.toContain("of the table");

  const contention = renderToStaticMarkup(<TableSignalFacts report={reportFor("mssql")} table={table} />);
  expect(labels(contention)).toEqual(["Lock waits", "Page latch waits", "Untrusted"]);
  expect(contention).toContain('<div class="v">200 ms</div>');
  expect(contention).not.toContain("other_index");
});

test("column statistics follow shared constraints and distinguish a missing read from a recorded empty one", () => {
  for (const [product, kind, label] of [["MySQL", "singleton", "Histograms"], ["MariaDB", null, "Column statistics"]] as const) {
    const report = reportFor("mysql", product);
    const render = () => renderToStaticMarkup(<TableSignalFacts report={report} table={table} />);
    expect(labels(render())).toEqual(["Constraints"]);
    report.snapshot.histograms = [];
    expect(labels(render())).toEqual(["Constraints", "Histograms"]);
    expect(render()).toContain("the optimizer guesses for unindexed filters");
    report.snapshot.histograms = [
      { schema: table.schema, table: "ORDERS", column: "total", kind, buckets: null },
      { schema: table.schema, table: "customers", column: "unused_column", kind, buckets: null },
    ];
    const markup = render();
    expect(labels(markup)).toEqual(["Constraints", label]);
    expect(markup).toContain("1 column");
    expect(markup).not.toContain("unused_column");
  }
});

test("native finding evidence keeps index scope and requires the recorded comparison before showing a delta", () => {
  const report = reportFor("mssql");
  report.snapshot.indexes.push({ ...index, name: "unrelated" }, { ...index, name: "second_member" });
  const members = [member, { ...member, index: "second_member" }];
  const finding = partial<Finding>({
    check: "plugin.escalation-pressure", facts: { refine_role: "lock-escalations", catalog_refs: members },
    subject: { kind: "table", name: "renamed table" }, metrics: [],
  });
  const render = () => renderToStaticMarkup(<SignalEvidence report={report} finding={finding} />);
  expect(render()).toContain('aria-label="Lock escalations on orders"');
  expect(render()).not.toContain("other_index");
  expect(render()).not.toContain("unrelated");
  expect(render()).toContain("second_member");
  expect(render()).toContain("A comparison needs matching native counter owners and reset generations.");
  report.snapshot.native = { engine: "mssql", facts: { escalations_before: { taken_at: "2026-01-02T03:04:05Z", tables: {} } } };
  expect(render()).toContain("A comparison needs matching native counter owners and reset generations.");
  finding.metrics = [{ key: "check.lock_escalations.metric.since_previous", label: "Escalations", unit: "count", text: null, value: 0 }];
  expect(render()).toContain("None since the previous scan");
  finding.metrics[0]!.value = 2;
  expect(render()).toContain("2 since the previous scan");

  finding.subject.name = "sales.orders";
  finding.facts!.catalog_refs = [member, { ...member, schema: "other", index: "other_index" }];
  expect(render()).toBe("");
  finding.check = "lock-escalations";
  delete finding.facts;
  expect(render()).toBe("");

  finding.subject = { kind: "index", name: "renamed index" };
  for (const [check, cause] of [
    ["hot-rows", "row-lock-contention"],
    ["last-page-insert", "index-page-latch-contention"],
  ] as const) {
    finding.check = "plugin.index-contention";
    finding.facts = partial<NonNullable<Finding["facts"]>>({ cause, catalog_refs: [member] });
    expect(render()).toContain('aria-label="Waits on orders_by_id"');
    expect(render()).toContain("id only grows, so inserts land on the last page.");
    finding.check = check;
    delete finding.facts;
    expect(render()).toBe("");
  }
  finding.facts = partial<NonNullable<Finding["facts"]>>({ cause: "row-lock-contention" });
  finding.subject.name = "sales.orders.orders_by_id";
  expect(render()).toBe("");
  finding.facts.catalog_refs = [{ ...member, index: "missing" }];
  expect(render()).toBe("");
  finding.facts.catalog_refs = [member, { ...member, index: "another" }];
  expect(render()).toBe("");
});

test("server evidence panels use the finding's signal slot", () => {
  const report = reportFor("mysql");
  report.snapshot.pressure = partial<NonNullable<Report["snapshot"]["pressure"]>>({
    replicas: [],
    signals: [{ key: "new-connections", label: "Connection rate", value: 12, unit: "per-second", status: "info", scope: "since-startup" }],
  });
  const finding = partial<Finding>({ check: "plugin.connection-load", facts: { signal_slot: "connection-churn" } });
  const render = () => renderToStaticMarkup(<SignalEvidence report={report} finding={finding} />);
  expect(render()).toContain("Connection rate");
  finding.check = "connection-churn";
  delete finding.facts;
  expect(render()).not.toContain("Connection rate");
});

test("native lock and latch warnings use the matching finding cause and table", () => {
  const report = reportFor("mssql");
  const render = () => renderToStaticMarkup(<TableSignalFacts report={report} table={table} />);
  for (const [check, cause, label] of [
    ["hot-rows", "row-lock-contention", "Lock waits"],
    ["last-page-insert", "index-page-latch-contention", "Page latch waits"],
  ] as const) {
    const warning = new RegExp(`class="fact warn"[^>]*><div class="l">${label}</div>`);
    const finding = partial<Finding>({
      check: "plugin.contention", facts: { cause, catalog_refs: [member] }, severity: "high", actionability: "needs-attention",
      subject: { kind: "index", name: "sales.orders.orders_by_id" },
    });
    report.findings = [finding];
    expect(render()).toMatch(warning);
    finding.subject.name = "renamed";
    expect(render()).toMatch(warning);
    finding.subject.name = "sales.orders.orders_by_id";
    finding.facts!.catalog_refs = [{ ...member, schema: "other", index: "other_index" }];
    expect(render()).not.toMatch(warning);
    finding.check = check;
    delete finding.facts;
    expect(render()).not.toMatch(warning);
  }
});

test("a profile without native slots retains portable constraints and omits native evidence", () => {
  withSeventhProfile(() => {
    const report = reportFor(seventh);
    const markup = renderToStaticMarkup(<TableSignalFacts report={report} table={table} />);
    expect(labels(markup)).toEqual(["Constraints"]);
    const finding = partial<Finding>({ check: "hot-rows", subject: { name: "sales.orders.orders_by_id" } });
    expect(renderToStaticMarkup(<SignalEvidence report={report} finding={finding} />)).toBe("");
  });
});
