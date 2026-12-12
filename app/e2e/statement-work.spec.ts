import { expect, test, type Page } from "@playwright/test";
import english from "../../locales/en.json" with { type: "json" };
import type { StatementCounterSnapshot } from "../src/gen/StatementCounterSnapshot";
import type { StatementWorkReport } from "../src/gen/StatementWorkReport";
import { statementEvidence, statementPoint, statementReport } from "../src/test/statement-work";
import { openConnection, waitForReport } from "./demo";

async function inject(page: Page, evidence: StatementCounterSnapshot, view: StatementWorkReport | null) {
  await waitForReport(page);
  await page.evaluate(async ({ path, evidence, view }) => {
    const { getState, setState, removeDetail, setShared } = await import(path) as typeof import("./report-store");
    const state = getState();
    if (state.report.status !== "ready") throw new Error("A ready report is required");
    const report = structuredClone(state.report.report);
    report.snapshot.pressure = null;
    report.snapshot.resources = [];
    report.snapshot.observations = [...(report.snapshot.observations ?? []).filter((o) => o.body.kind !== "statement-work"), { source: evidence.source, scope: "database", body: { kind: "statement-work", data: evidence } }];
    removeDetail(report, "statement_work");
    if (view) setShared(report, { kind: "statement_work", body: view });
    setState({ report: { ...state.report, report } });
  }, { path: "/e2e/report-store.ts", evidence, view });
}

test("statement outcomes stay folded and paged while preserving exact errors, measured zero and native context", async ({ page }, info) => {
  await openConnection(page, "mysql-demo");
  const rows = Array.from({ length: 12 }, (_, index) => statementPoint(index));
  const hostile = rows[0]!;
  if (hostile.body.kind !== "statement-counters") throw new Error("Statement fixture required");
  const label = "<script>statement_context()</script>https://fixture.invalid";
  hostile.body.data.identity.qualifiers.schema = label;
  const view = statementReport(rows);
  await inject(page, statementEvidence([...rows].reverse()), view);
  await page.locator('[data-tile="health"]').click();
  const region = page.getByRole("region", { name: view.title, exact: true });
  const records = region.locator(".observation-grid > .operational-card");
  await expect(region).toBeVisible();
  await expect(region.locator("details[open]")).toHaveCount(0);
  await expect(records).toHaveCount(10);
  await expect(records.first()).not.toBeVisible();
  await region.screenshot({ path: info.outputPath("statement-outcomes-collapsed.png") });

  await region.getByText(english["ui.statement_work.inspect"], { exact: true }).click();
  const first = records.first();
  await expect(first).toContainText("9007199254740993");
  await expect(first).not.toContainText("9007199254740992");
  await expect(first.locator("dd")).toContainText(["0"]);
  await expect(first).toContainText("2020-01-01T12:00:00.123456Z");
  await first.getByText(english["ui.memory_participants.native_properties"], { exact: true }).click();
  await expect(first.getByText(label, { exact: true })).toBeVisible();
  await expect(first.locator("script, img, a")).toHaveCount(0);

  await region.getByRole("button", { name: english["ui.termination_history.next"], exact: true }).click();
  await expect(records).toHaveCount(2);
  await records.first().getByText(english["ui.memory_participants.native_properties"], { exact: true }).click();
  await expect(records.first()).toContainText("schema-10");
  await page.setViewportSize({ width: 480, height: 800 });
  const bounds = await region.evaluate((element) => ({ width: element.clientWidth, scroll: element.scrollWidth }));
  expect(bounds.scroll).toBeLessThanOrEqual(bounds.width + 1);
  await region.screenshot({ path: info.outputPath("statement-outcomes-narrow.png") });
});

test("statement source failures and a changed native schema cannot turn into borrowed counts or healthy emptiness", async ({ page }) => {
  await openConnection(page, "mysql-demo");
  const view = statementReport();
  const changed = statementPoint();
  if (changed.body.kind !== "statement-counters") throw new Error("Statement fixture required");
  changed.body.data.identity.qualifiers.schema = "unrelated-schema";
  await inject(page, statementEvidence([changed]), view);
  await page.locator('[data-tile="health"]').click();
  const region = page.getByRole("region", { name: view.title, exact: true });
  await region.getByText(english["ui.statement_work.inspect"], { exact: true }).click();
  await expect(region).toContainText(english["ui.memory_failures.missing_row"]);
  await expect(region).not.toContainText("9007199254740993");

  const unavailable = statementEvidence([]);
  unavailable.context = null;
  unavailable.coverage.state = "unavailable";
  const failed = statementReport([]);
  failed.source_state = "unavailable";
  failed.source_reason = "Native statement permission denied.";
  await inject(page, unavailable, failed);
  await expect(region.locator("article")).toHaveCount(0);
  await region.getByText(english["ui.memory_failures.limitations"], { exact: true }).click();
  await expect(region).toContainText(failed.source_reason);
  await expect(region).not.toContainText("9007199254740993");

  await inject(page, unavailable, null);
  const withheld = page.getByRole("region", { name: english["view.statement_work.title"], exact: true });
  await expect(withheld).toBeVisible();
  await expect(withheld).not.toContainText(english["ui.health.empty"]);
  await expect(withheld.getByText(english["view.statement_work.invalid"], { exact: true })).toBeVisible();
});

test("a node statement displays the retry reasons supplied by its offline report", async ({ page }) => {
  await openConnection(page, "yugabyte-demo");
  const row = statementPoint();
  if (row.body.kind !== "statement-counters") throw new Error("Statement fixture required");
  row.source = "ysql-node-pg-stat-statements";
  row.body.data.scope = "node";
  row.body.data.identity = { query_id: "-42", qualifiers: { node: "0123456789abcdef0123456789abcdef", userid: "10", database_oid: "16384" } };
  row.body.data.totals = [{ key: { kind: "native", name: "ysql.conflict_retries" }, unit: { kind: "count" }, total: { kind: "integer", value: "1220" } }];
  const evidence = statementEvidence([row]);
  evidence.source = row.source;
  evidence.coverage.source = row.source;
  const report = statementReport([row]);
  report.source = row.source;
  report.entries[0]!.outcomes = { errors: null, warnings: null, retries: { conflicts: "1220", total: null, read_restarts: null } };
  const label = english["view.statement_work.outcome.conflicts"];
  report.entries[0]!.outcome_metrics = [{ key: "view.statement_work.outcome.conflicts", label, value: 0, unit: "text", text: "1220" }];
  await inject(page, evidence, report);
  await page.locator('[data-tile="health"]').click();
  const region = page.getByRole("region", { name: report.title, exact: true });
  await region.getByText(english["ui.statement_work.inspect"], { exact: true }).click();
  await expect(region.getByText(label, { exact: true })).toBeVisible();
  await expect(region.getByText("1220", { exact: true })).toBeVisible();
});
