import { expect, test, type Page } from "@playwright/test";
import english from "../../locales/en.json" with { type: "json" };
import type { JobsReport } from "../src/gen/JobsReport";
import { jobPoint, jobsEvidence, jobsReport, agentJobEvidence, agentJobsReport } from "../src/test/jobs";
import type { JobsViewEvidence } from "../src/views/engine-registry";
import { openConnection, waitForReport } from "./demo";

async function installJobs(page: Page, evidence: JobsViewEvidence, history: JobsReport, comparison = false) {
  await waitForReport(page);
  await page.evaluate(async ({ path, evidence, history, comparison }) => {
    const { getState, setState, changeRequest, setPartialJobs } = await import(path) as typeof import("./report-store");
    const current = getState().report;
    if (current.status !== "ready") throw new Error("Ready fixture report required");
    const report = structuredClone(current.report);
    const { fact } = evidence;
    report.snapshot.observations = [
      ...(report.snapshot.observations ?? []).filter(({ body }) =>
        !(body.kind === "engine" && body.data.engine === fact.engine && body.data.fact.kind === fact.fact.kind)),
      { source: history.sources[0]!.source, scope: history.context.target.scope === "shared" ? "server" : "database",
        body: { kind: "engine", data: fact } },
    ];
    report.snapshot.sources = history.sources;
    setPartialJobs(report, history);
    setState({
      report: { ...current, report },
      ...(comparison ? { view: "overview", changes: changeRequest() } : {}),
    });
  }, { path: "/e2e/report-store.ts", evidence, history, comparison });
}

test("recorded native jobs disclose bounded exact points and limits without worker or SQL actions", async ({ page }) => {
  await openConnection(page, "pg-demo");
  const rows = Array.from({ length: 12 }, (_, index) => jobPoint(index));
  const report = jobsReport(rows);
  await installJobs(page, jobsEvidence(rows), report);
  await page.locator('[data-tile="health"]').click();
  const region = page.getByRole("region", { name: report.title, exact: true });
  await expect(region).toBeVisible();
  await expect(region.locator("details[open]")).toHaveCount(0);
  const cards = region.locator(".observation-grid > .operational-card");
  await expect(cards).toHaveCount(10);
  await expect(cards.first()).not.toBeVisible();
  await region.getByText(english["ui.jobs.inspect"], { exact: true }).click();
  await expect(cards.first()).toContainText("9007199254740993");
  await expect(cards.first()).not.toContainText("9007199254740992");
  await expect(cards.nth(1)).toContainText("9007199254740993");
  await expect(cards.first().locator("script")).toHaveCount(0);
  await cards.first().getByText(english["ui.memory_failures.investigation"], { exact: true }).click();
  await expect(cards.first()).toContainText("without executing the job");
  await region.getByRole("button", { name: english["ui.termination_history.next"], exact: true }).click();
  await expect(cards).toHaveCount(2);
  await expect(cards.first().getByRole("heading")).toHaveText("Native job 1010");
  await region.getByText(english["ui.memory_failures.limitations"], { exact: true }).click();
  await expect(region).toContainText("Job history retention and logging remain incomplete.");
  const html = await region.innerHTML();
  expect(html).not.toContain("private-read-host-canary");
  expect(html).not.toContain("private-read-database-canary");
  await expect(region.getByRole("button", { name: /cancel|kill|terminate|execute|run job/i })).toHaveCount(0);
});

test("comparison history refuses a different original source without hiding its qualified sibling", async ({ page }) => {
  await openConnection(page, "pg-demo");
  const rows = [jobPoint(0), jobPoint(1)];
  const report = jobsReport(rows);
  rows[1]!.source = "unrelated-native-source";
  await installJobs(page, jobsEvidence(rows), report, true);
  const context = page.locator("details.wc-group").filter({ hasText: english["ui.what_changed.jobs_context.title"] });
  await context.locator(":scope > summary").click();
  const region = context.getByRole("region", { name: report.title, exact: true });
  await region.getByText(english["ui.jobs.inspect"], { exact: true }).click();
  const cards = region.locator(".observation-grid > .operational-card");
  await expect(cards.first()).toContainText("9007199254740993");
  await expect(cards.nth(1)).toContainText(english["ui.memory_failures.missing_row"]);
  await expect(cards.nth(1)).not.toContainText("9007199254740993");
});

test("Agent retained history opens as exact native text with independent local-time and current-definition limits", async ({ page }) => {
  await openConnection(page, "mssql-demo");
  const evidence = agentJobEvidence();
  const report = agentJobsReport(evidence);
  await installJobs(page, evidence, report);
  await page.locator('[data-tile="health"]').click();
  const region = page.getByRole("region", { name: report.title, exact: true });
  await expect(region).toBeVisible();
  await expect(region.locator("details[open]")).toHaveCount(0);
  const card = region.locator(".observation-grid > .operational-card").first();
  await expect(card).not.toBeVisible();
  await region.getByText(english["ui.jobs.inspect"], { exact: true }).click();
  await expect(card).toContainText("2147483647");
  await expect(card).toContainText("250101");
  await expect(card.locator("script")).toHaveCount(0);
  await card.getByText(english["ui.memory_failures.investigation"], { exact: true }).click();
  await expect(card).toContainText("without executing jobs");
  await region.getByText(english["ui.memory_failures.limitations"], { exact: true }).click();
  await expect(region).toContainText("Job local times have no recorded offset.");
  await expect(region).toContainText("An old failure does not establish a current failing job.");
  await expect(region.getByRole("button", { name: /execute|run job|kill|terminate/i })).toHaveCount(0);
});

test("What Changed keeps unplaced job context folded and opens the original history with the keyboard", async ({ page }) => {
  await openConnection(page, "mssql-demo");
  const evidence = agentJobEvidence();
  const report = agentJobsReport(evidence);
  await installJobs(page, evidence, report, true);
  const context = page.locator("details.wc-group").filter({ hasText: english["ui.what_changed.jobs_context.title"] });
  await expect(context).toBeVisible();
  await expect(context).not.toHaveAttribute("open", "");
  const summary = context.locator(":scope > summary");
  await summary.focus();
  await summary.press("Enter");
  await expect(context).toHaveAttribute("open", "");
  await expect(context).toContainText(english["ui.what_changed.jobs_context.clock"]);
  await expect(context).toContainText(english["ui.what_changed.jobs_context.coverage"]);
  const history = context.getByRole("region", { name: report.title, exact: true });
  const card = history.locator(".observation-grid > .operational-card").first();
  await expect(card).not.toBeVisible();
  await history.getByText(english["ui.jobs.inspect"], { exact: true }).click();
  await expect(card).toContainText("2147483647");
  await expect(card.locator("script")).toHaveCount(0);
  const executionSummary = card.getByText(english["ui.jobs.execution.inspect"], { exact: true });
  await executionSummary.focus();
  await executionSummary.press("Enter");
  await expect(card.locator("details[open]")).toHaveCount(1);
  await expect(card).toContainText("without a recorded UTC offset");
  await expect(card).toContainText("20261115");
  await expect(card).toContainText("123456");
  await executionSummary.press("Enter");
  await expect(card.locator("details[open]")).toHaveCount(0);
  await expect(history.getByRole("button", { name: /execute|run job|kill|terminate/i })).toHaveCount(0);
  await summary.focus();
  await summary.press("Enter");
  await expect(card).not.toBeVisible();
});
