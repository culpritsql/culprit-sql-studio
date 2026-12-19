import { expect, test } from "@playwright/test";
import { join } from "node:path";
import pgDemo from "../../fixtures/demo/pg-demo.report.json" with { type: "json" };

const fixture = "/e2e/engine-registry-fixture.tsx";
const screenshotDir = process.env.CULPRIT_UI_SHOTS;
const refusalScreenshot = process.env.CULPRIT_UI_REFUSAL_SHOT;
const unsupported = "This build of Culprit has no eighth support";

test("A generated engine without a UI entry gets a neutral badge at both sizes", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async (path) => (await import(path)).showBadges(), fixture);
  const samples = page.getByTestId("badge-samples");
  const badges = samples.getByRole("img", { name: "Seventh · production" });
  await expect(badges).toHaveCount(2);
  await expect(badges.nth(0)).toHaveClass("engine-badge engine-neutral size-sm");
  await expect(badges.nth(1)).toHaveClass("engine-badge engine-neutral size-md");
  await expect(samples.locator(".engine-badge img")).toHaveCount(4);
  await expect.poll(() => samples.locator("img").evaluateAll((images) => images.every((image) => image instanceof HTMLImageElement && image.naturalWidth > 0))).toBe(true);
  if (screenshotDir) await samples.screenshot({ path: join(screenshotDir, "neutral-badges.png"), animations: "disabled" });
});

test("An unregistered saved engine is visible and the connection picker remains usable", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async (path) => (await import(path)).saveSeventhSelection(), fixture);

  await page.getByRole("button", { name: "New connection", exact: true }).click();
  const picker = page.locator(".engine-picker");
  const trigger = picker.locator(".engine-trigger");
  await expect(trigger).toHaveText("Seventh");
  await expect(trigger.getByRole("img", { name: "Seventh", exact: true })).toBeVisible();

  await trigger.click();
  const list = picker.getByRole("listbox");
  await expect(list.getByRole("option", { selected: true })).toHaveText("Seventh");
  if (screenshotDir) await page.screenshot({ path: join(screenshotDir, "unregistered-picker.png"), animations: "disabled" });

  await picker.getByRole("combobox").fill("Postgre");
  await expect(list.getByRole("option")).toHaveText("PostgreSQL");
  await picker.getByRole("combobox").press("Enter");
  await expect(trigger).toHaveText("PostgreSQL");
});

test("A restored demo connection for an unknown engine is refused and can still be removed", async ({ page }) => {
  const dashboardLoads: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/src/views/Dashboard.tsx") dashboardLoads.push(request.url());
  });
  await page.addInitScript(() => localStorage.setItem("culprit.last.v2", JSON.stringify(["target", "eighth", "demo-pg-demo"])));
  const report = { ...pgDemo, snapshot: { ...pgDemo.snapshot, server: { ...pgDemo.snapshot.server, engine: "eighth" } } };
  await page.route(/\/fixtures\/demo\/pg-demo\.report\.json(?:\?|$)/, (route) =>
    route.fulfill({ contentType: "application/javascript", body: `export default ${JSON.stringify(report)};` }));
  await page.goto("/");
  const main = page.getByRole("main");
  await expect(main.getByRole("alert")).toHaveText(new RegExp(unsupported));
  await expect(main.locator(".topbar")).toHaveCount(0);
  expect(dashboardLoads).toEqual([]);
  if (refusalScreenshot) await page.screenshot({ path: refusalScreenshot, animations: "disabled" });

  await main.getByRole("button", { name: "Connections", exact: true }).click();
  const card = page.locator(".conn-card").filter({ hasText: "pg-demo" });
  await expect(card).toContainText(unsupported);
  await expect(card.getByRole("img", { name: /eighth/ })).toHaveClass(/engine-neutral/);
  await expect(card.locator(".conn-tools button")).toHaveCount(1);
  await card.locator(".conn-open").click();
  await expect(main.getByRole("alert")).toHaveText(new RegExp(unsupported));
  await main.getByRole("button", { name: "Connections", exact: true }).click();
  await card.getByRole("button", { name: "More actions for pg-demo", exact: true }).click();
  await card.getByRole("menuitem", { name: "Remove", exact: true }).click();
  await card.getByRole("button", { name: "Remove", exact: true }).click();
  await expect(card).toHaveCount(0);
});

test("An unknown report engine is refused even when the connection has complete facts", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async (path) => (await import(path)).openFixtureWorkspace(true), fixture);
  await expect(page.getByRole("main").getByRole("alert")).toHaveText(new RegExp(unsupported));
  await expect(page.locator(".topbar")).toHaveCount(0);
});

test("A complete profile without UI extras opens the generic workspace", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async (path) => (await import(path)).openFixtureWorkspace(), fixture);
  const main = page.getByRole("main");
  await expect(main.locator(".topbar")).toContainText("No query history in this scan");
  await main.locator('[data-tile="health"]').click();
  await expect(page.getByRole("heading", { name: "No health signals in this scan" })).toBeVisible();
  await expect(page.locator(".health-tab")).toContainText("This scan has no query history.");
  await page.keyboard.press("Escape");
  await page.getByRole("navigation").getByRole("button", { name: /^Findings/ }).click();
  await expect(main.locator(".waits-vital")).toContainText("No statement history was collected.");
  await page.getByRole("navigation").getByRole("button", { name: /^Schema/ }).click();
  await expect(main.locator(".td-head").getByRole("heading", { name: "observed.orders" })).toBeVisible();
  await expect(main.locator(".td-head")).not.toContainText("Statistics");
});

test("Parsing an unsupported engine never shows a form that can test or save", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async (path) => (await import(path)).installParsedEngine(false), fixture);
  await page.getByRole("button", { name: "New connection", exact: true }).click();
  await page.getByLabel("Connection string").fill("unknown://localhost/orders");
  await expect(page.locator(".new-conn")).toContainText(unsupported);
  await expect(page.getByLabel("TLS mode")).toHaveCount(0);
  await expect(page.getByRole("button", { name: /^(Test|Connect and scan)$/ })).toHaveCount(0);
  expect(await page.evaluate(async (path) => (await import(path)).connectionRequests, fixture)).toEqual({ tested: [], saved: [] });
});

test("A generated-only file engine is named by its profile and sends no hidden TLS settings", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async (path) => (await import(path)).installParsedEngine(true), fixture);
  await page.getByRole("button", { name: "New connection", exact: true }).click();
  await page.getByLabel("Database file", { exact: true }).fill("/tmp/order-fixture.seventh");
  await expect(page.getByText("Seventh opens a local file. Network TLS settings do not apply.")).toBeVisible();
  await expect(page.getByLabel("TLS mode")).toHaveCount(0);
  await page.getByRole("button", { name: "Test", exact: true }).click();
  await page.getByRole("button", { name: "Connect and scan" }).click();
  const sent = await page.evaluate(async (path) => (await import(path)).connectionRequests, fixture);
  expect(sent.tested).toHaveLength(2);
  expect(sent.saved).toHaveLength(1);
  for (const payload of [...sent.tested, ...sent.saved]) expect(payload).not.toHaveProperty("security");
});

test("Discovery and connection import can list an unsupported candidate without offering to save it", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async (path) => (await import(path)).installUnsupportedCandidates(), fixture);
  await page.getByRole("button", { name: "From Azure", exact: true }).click();
  const panel = page.locator(".conn-panel");
  await expect(panel.getByText(unsupported)).toBeVisible();
  await expect(panel.getByRole("checkbox")).toBeDisabled();
  await expect(panel.getByRole("button", { name: "Add 0 connections" })).toBeDisabled();

  await page.getByRole("button", { name: "Import", exact: true }).click();
  await expect(panel.getByText(unsupported)).toBeVisible();
  await expect(panel.getByRole("checkbox")).toBeDisabled();
  await expect(panel.getByRole("button", { name: "Import 0 connections" })).toBeDisabled();
});
