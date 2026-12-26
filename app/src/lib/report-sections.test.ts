import { expect, test } from "bun:test";
import { readFileSync } from "node:fs";
import mssqlJson from "../../../fixtures/demo/report-sections/mssql-agent-and-suspect-pages.report.json";
import mysqlJson from "../../../fixtures/demo/report-sections/mysql-events.report.json";
import coverage from "../../../fixtures/report-sections/mysql-events-coverage.json";
import type { Report } from "../gen/Report";
import { fromRust } from "../test/fixtures";
import { healthReportFixture, nativeSection, ownSection, sharedSection } from "../test/health-report";
import { taskSpaceReport } from "../test/task-space";
import { ownReport, sectionBody } from "./report-sections";

const mssql = fromRust<Report>(mssqlJson);
const mysql = fromRust<Report>(mysqlJson);
const modelSource = readFileSync(new URL("../../../crates/culprit-core/src/model/mod.rs", import.meta.url), "utf8");
const formatDefinition = /^pub const SNAPSHOT_FORMAT: u32 = (\d+);$/m.exec(modelSource);
if (!formatDefinition) throw new Error("Missing authoritative SNAPSHOT_FORMAT");
const snapshotFormat = Number(formatDefinition[1]);

test("the retained suspect-pages section records zero active rows in a collected sample", () => {
  expect(mssql.snapshot.format).toBe(snapshotFormat);
  const generic = mssql.sections.filter((section) => section.kind === "generic");
  expect(generic).toHaveLength(1);
  const section = generic[0]!;
  expect(section.header).toMatchObject({
    id: "suspect_pages",
    status: "collected",
    observed_rows: 1,
    sources: [{ source: "suspect_pages", state: "collected" }],
    unavailable_reasons: [],
    provenance: {
      engine: "mssql", database: mssql.snapshot.identity, scan_id: mssql.snapshot.id,
      taken_at: mssql.snapshot.taken_at,
    },
  });
  const counter = (key: string) => section.body.values.find((value) => value.key === key)?.cell;
  expect(counter("active_rows")).toEqual({ kind: "counter", value: "0" });
  expect(counter("retained_rows")).toEqual({ kind: "counter", value: "3" });
});

test("Agent and Event Scheduler rows retain their own source and observation keys in the shared Jobs section", () => {
  const receipts = [
    { report: mssql, engine: "mssql", source: "mssql-agent-job-history", key: "original-agent-history" },
    { report: mysql, engine: "mysql", source: "mysql-scheduled-events", key: "original-event" },
  ];
  for (const { report, engine, source, key } of receipts) {
    const { snapshot } = report;
    const jobs = report.sections.filter((section) => section.kind === "jobs");
    expect(jobs).toHaveLength(1);
    const section = jobs[0]!;
    expect(snapshot.format).toBe(snapshotFormat);
    expect(section.header).toMatchObject({
      id: "jobs", status: "collected", observed_rows: 1, sources: [{ source, state: "collected" }],
      provenance: { engine, database: snapshot.identity, scan_id: snapshot.id, taken_at: snapshot.taken_at },
    });
    expect(section.rows).toHaveLength(1);
    expect(section.rows[0]).toMatchObject({ source, observation_key: key });
    expect(section.rows[0]?.state).toBe(engine === "mssql" ? "failed" : null);
  }
});

test("measured-empty scheduler coverage carries zero while unavailable coverage carries a reason", () => {
  expect(coverage.empty.header).toMatchObject({
    id: "jobs", status: "empty", observed_rows: 0, unavailable_reasons: [],
    sources: [{ source: "mysql-scheduled-events", state: "empty" }],
  });
  expect(coverage.unavailable.header).toMatchObject({
    id: "jobs", status: "unavailable", observed_rows: null,
    sources: [{ source: "mysql-scheduled-events", state: "unavailable" }],
  });
  expect(coverage.unavailable.header.unavailable_reasons).toHaveLength(1);
  expect(coverage.unavailable.header.unavailable_reasons[0]?.source).toBe("mysql-scheduled-events");
  expect(coverage.unavailable.header.unavailable_reasons[0]?.message.text).not.toBe("");
  expect(coverage.empty.rows).toEqual([]);
  expect(coverage.unavailable.rows).toEqual([]);
});

test("section lookup keeps measured empty details separate from missing and generic sections", () => {
  const report = healthReportFixture({ sections: [
    nativeSection({ kind: "index_configuration", body: [] }),
    sharedSection({ kind: "source_acquisitions", body: [] }),
    { kind: "generic", header: { id: "indexed_views" } },
  ] });
  for (const section of report.sections) {
    if (section.kind === "native" || section.kind === "shared") expect(section.header.id).toBe(section.detail.kind);
  }
  expect(sectionBody(report, "native", "index_configuration")).toEqual([]);
  expect(sectionBody(report, "shared", "source_acquisitions")).toEqual([]);
  expect(sectionBody(report, "native", "indexed_views")).toBeUndefined();
  expect(sectionBody(report, "shared", "provider_acquisition")).toBeUndefined();
});

test("a report that only one engine has is found beside the shared ones, and only once it is there", () => {
  const body = taskSpaceReport();
  const own = ownSection({ engine: "mssql", report: { kind: "task_space", body } });
  expect(ownReport(healthReportFixture({ sections: [nativeSection({ kind: "index_configuration", body: [] }), own] }), "mssql", "task_space")).toEqual(body);
  expect(ownReport(healthReportFixture({ sections: [nativeSection({ kind: "index_configuration", body: [] })] }), "mssql", "task_space")).toBeUndefined();
});
