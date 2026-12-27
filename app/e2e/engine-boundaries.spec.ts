import { expect, test, type Page } from "@playwright/test";
import { unknownEngine } from "../src/test/seventh-engine";
import { blockingEvidence } from "../src/test/blocking";
import { progressObservation, progressPlan } from "../src/test/query-progress";
import { openConnection, waitForReport } from "./demo";
import { showLiveActions, type ActionWindow } from "./live-actions";
import { progressCalls, replaceProgress, showProgress } from "./query-progress";

const refusal = `This build of Culprit has no ${unknownEngine} support`;
const apiPath = "/src/lib/api.ts";
const storePath = "/src/lib/store.ts";

async function expectShellRefusal(page: Page) {
  await expect(page.getByRole("alert").filter({ hasText: refusal })).toHaveCount(1);
  await expect(page.locator(".sidebar")).toBeVisible();
  await expect(page.locator(".topbar")).toBeVisible();
}

test("a foreign Live action target clears the failed view and retires its session poll", async ({ page }) => {
  await page.clock.install();
  const live = blockingEvidence();
  live.blocking = null;
  await showLiveActions(page, live);
  await expect(page.locator('tr[data-session="30"] button').first()).toBeVisible();
  await page.evaluate((engine) => {
    const target = (window as ActionWindow).liveActionProbe.frames["pg-demo"]!.sessions[0]!.action_target!.context.target;
    if (target.scope !== "database") throw new Error("Missing database target");
    target.identity.engine = engine;
  }, unknownEngine);
  await page.clock.runFor(2500);
  await expectShellRefusal(page);
  await expect(page.locator('tr[data-session="30"]')).toHaveCount(0);
  const reads = () => page.evaluate(() => (window as ActionWindow).liveActionProbe.reads.length);
  const stopped = await reads();
  expect(stopped).toBeGreaterThan(1);
  await page.clock.runFor(5000);
  expect(await reads()).toBe(stopped);
  await expectShellRefusal(page);
});

for (const foreign of ["progress", "plan"] as const) {
  test(`a foreign ${foreign} reply clears and stops progress without stopping Live`, async ({ page }) => {
    await page.clock.install();
    const plan = progressPlan("Initial plan");
    await showProgress(page, progressObservation({ plan }));
    await expect(page.locator(".qp-plan")).toContainText("Initial plan");
    if (foreign === "plan") plan.engine = unknownEngine;
    await replaceProgress(page, progressObservation({
      engine: foreign === "progress" ? unknownEngine : plan.engine, plan, request_key: "replacement",
    }));
    await page.clock.runFor(1200);
    await expectShellRefusal(page);
    await expect(page.locator(".qprog")).toHaveCount(0);
    await expect(page.locator('tr[data-session="42"]')).toBeVisible();
    const stopped = (await progressCalls(page)).length;
    await page.clock.runFor(3500);
    expect(await progressCalls(page)).toHaveLength(stopped);
    await expectShellRefusal(page);
    await page.getByRole("alert").getByRole("button", { name: "Close", exact: true }).click();
    await expect(page.getByText(refusal)).toHaveCount(0);
  });
}

test("a foreign dashboard refresh clears the route and stops the refresh", async ({ page }) => {
  await page.clock.install();
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await expect(page.locator('[data-tile="health"]')).toBeVisible();
  await page.evaluate(async ({ apiPath, storePath }) => {
    const client = await (await import(apiPath) as typeof import("../src/lib/api")).api();
    const probe = { reads: [] as string[], engine: null as typeof unknownEngine | null };
    Object.assign(window, { foreignDashboard: probe });
    client.dashboardLive = async (target, dashboard) => {
      probe.reads.push(target.name);
      return { dashboard: { ...dashboard, engine: probe.engine ?? dashboard.engine }, live: null, error: null };
    };
    (await import(storePath) as typeof import("../src/lib/store")).setState({ view: "overview" });
  }, { apiPath, storePath });
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Findings");
  await page.getByRole("navigation").getByRole("button", { name: /^Dashboard/ }).click();
  const reads = () => page.evaluate(() => (window as unknown as { foreignDashboard: { reads: string[] } }).foreignDashboard.reads);
  await expect.poll(reads).toEqual(["pg-demo"]);
  await page.evaluate((engine) => {
    (window as unknown as { foreignDashboard: { engine: string } }).foreignDashboard.engine = engine;
  }, unknownEngine);
  await page.clock.runFor(5200);
  await expectShellRefusal(page);
  await expect(page.locator('[data-tile="health"]')).toHaveCount(0);
  expect(await reads()).toEqual(["pg-demo", "pg-demo"]);
  await page.clock.runFor(11000);
  expect(await reads()).toEqual(["pg-demo", "pg-demo"]);
  await expectShellRefusal(page);
});

test("a foreign waits reply closes only its request owner and can be dismissed", async ({ page }) => {
  await page.clock.install();
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await expect(page.locator('[data-tile="health"]')).toBeVisible();
  await page.evaluate(async ({ apiPath, engine }) => {
    const client = await (await import(apiPath) as typeof import("../src/lib/api")).api();
    const original = client.waits;
    const reads: string[] = [];
    Object.assign(window, { foreignWaitsReads: reads });
    client.waits = async (...args) => {
      reads.push(args[0].name);
      const reply = (await original(...args))!;
      return { ...reply, engine };
    };
  }, { apiPath, engine: unknownEngine });
  await page.locator('[data-tile="health"]').click();
  await expectShellRefusal(page);
  await expect(page.locator(".waits-sheet")).toHaveCount(0);
  await expect(page.locator('[data-tile="health"]')).toBeVisible();
  const reads = () => page.evaluate(() => (window as unknown as { foreignWaitsReads: string[] }).foreignWaitsReads);
  const stopped = await reads();
  expect(stopped).toContain("pg-demo");
  await page.clock.runFor(11000);
  expect(await reads()).toEqual(stopped);
  await expectShellRefusal(page);
  await page.getByRole("alert").getByRole("button", { name: "Close", exact: true }).click();
  await expect(page.getByText(refusal)).toHaveCount(0);
});

test("a foreign desktop plan reply is refused within the plan surface and the catalogue stays usable", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await page.evaluate(async ({ apiPath, storePath, plan }) => {
    const client = await (await import(apiPath) as typeof import("../src/lib/api")).api();
    client.parsePlan = async () => plan;
    (await import(storePath) as typeof import("../src/lib/store")).setState({ view: "plans" });
  }, { apiPath, storePath, plan: { ...progressPlan("Foreign desktop operator"), engine: unknownEngine } });
  await page.locator('input[type="file"]').first().setInputFiles({
    name: "foreign-desktop-plan.json", mimeType: "application/json", buffer: Buffer.from("{}"),
  });
  await expectShellRefusal(page);
  await expect(page.locator(".plans-main .plan-surface")).toHaveCount(0);
  await expect(page.locator(".plans-list")).toContainText("foreign-desktop-plan");
  await expect(page.locator(".plans-list button").first()).toBeEnabled();
});

test("the browser JSON parser admits pasted and file plans before adding either side to a comparison", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await page.keyboard.press("7");
  const plan = progressPlan("Admitted comparison input");
  await page.locator('input[type="file"]').first().setInputFiles({
    name: "comparison-a.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(plan)),
  });
  await expect(page.locator(".plans-main .plan-surface")).toBeVisible();
  await page.locator('input[type="file"]').first().setInputFiles({
    name: "comparison-b.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify({ ...plan, engine: unknownEngine })),
  });
  await expect(page.locator(".plans-error")).toHaveText(refusal);
  await expect(page.getByRole("button", { name: "Compare", exact: true })).toBeDisabled();
  await page.evaluate((text) => {
    const clipboardData = new DataTransfer();
    clipboardData.setData("text/plain", text);
    window.dispatchEvent(new ClipboardEvent("paste", { clipboardData }));
  }, JSON.stringify({ ...plan, engine: unknownEngine }));
  await expect(page.locator(".plans-error")).toHaveText(refusal);
  await expect(page.locator(".plans-main .plan-surface")).toBeVisible();
  await expect(page.locator(".plans-list")).not.toContainText("comparison-b");
});


test("a foreign Explain reply refuses only the editor's plan viewer", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await page.keyboard.press("6");
  await expect(page.locator(".cm-content")).toBeFocused();
  await page.keyboard.insertText("SELECT 1");
  await page.evaluate(async ({ apiPath, plan }) => {
    const client = await (await import(apiPath) as typeof import("../src/lib/api")).api();
    client.explain = async () => plan;
  }, { apiPath, plan: { ...progressPlan("Foreign Explain operator"), engine: unknownEngine } });
  await page.getByRole("button", { name: /^Explain/ }).click();
  await expectShellRefusal(page);
  await expect(page.locator(".cm-content")).toContainText("SELECT 1");
  await expect(page.locator(".plan-surface")).toHaveCount(0);
});

test("an obsolete dashboard binding stops polling and shows the refusal", async ({ page }) => {
  await page.clock.install();
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await expect(page.locator('[data-tile="health"]')).toBeVisible();
  await page.evaluate(async ({ apiPath, storePath }) => {
    const client = await (await import(apiPath) as typeof import("../src/lib/api")).api();
    const probe = { reads: 0 };
    Object.assign(window, { staleDashboard: probe });
    client.dashboardLive = async () => {
      probe.reads++;
      throw { code: "invalid_input", message: "The dashboard binding was revoked." };
    };
    (await import(storePath) as typeof import("../src/lib/store")).setState({ view: "overview" });
  }, { apiPath, storePath });
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Findings");
  await page.getByRole("navigation").getByRole("button", { name: /^Dashboard/ }).click();
  await expect(page.getByText("The dashboard binding was revoked.")).toBeVisible();
  await page.clock.runFor(16000);
  expect(await page.evaluate(() => (window as unknown as { staleDashboard: { reads: number } }).staleDashboard.reads)).toBe(1);
});
