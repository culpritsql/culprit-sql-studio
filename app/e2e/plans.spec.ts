import { expect, type Page, test } from "@playwright/test";
import { openConnection, section } from "./demo";

async function openSamplePlan(page: Page) {
  await openConnection(page, "pg-demo");
  await page.keyboard.press("7");
  await expect(section(page)).toHaveText("Plans");

  await page.getByRole("button", { name: "PostgreSQL PostgreSQL", exact: true }).click();
  await page.getByRole("button", { name: "One plan" }).click();
  const main = page.getByRole("main");
  await expect(main.getByRole("heading", { level: 2, name: /^Plan \d+$/ })).toBeVisible();
  return main;
}

test("A sample plan draws its steps, a step explains itself, and the view tabs follow the arrow keys", async ({ page }) => {
  const main = await openSamplePlan(page);
  // The assessment's caveats sit behind an ⓘ beside the plan's kind on its header line.
  const about = main.locator(".pv-head .pv-info");
  await expect(about.locator("summary")).toHaveAttribute("aria-label", "About this plan");
  await expect(about.getByRole("note")).toBeHidden();
  await about.locator("summary").focus();
  await page.keyboard.press("Enter");
  await expect(about.getByRole("note")).toBeVisible();
  await page.keyboard.press("Space");
  await expect(about.getByRole("note")).toBeHidden();

  await main.getByRole("button", { name: "Seq Scan on orders, 43% of the work" }).click();
  await expect(main.getByRole("heading", { name: "What it does" })).toBeVisible();
  await expect(main.getByRole("code").filter({ hasText: "(status = 'shipped'::text)" })).toBeVisible();

  const views = main.getByRole("tablist", { name: "Plan view" });
  await views.getByRole("tab", { name: "Diagram" }).focus();
  await page.keyboard.press("ArrowRight");
  await expect(views.getByRole("tab", { name: "Tree" })).toHaveAttribute("aria-selected", "true");
  await expect(views.getByRole("tab", { name: "Tree" })).toBeFocused();
});

test("Operation headers sort the plan with Enter and Space and keep keyboard focus", async ({ page }) => {
  const main = await openSamplePlan(page);
  await main.getByRole("tablist", { name: "Plan view" }).getByRole("tab", { name: "Operations" }).click();
  const table = main.locator(".ops-table");
  const operators = table.locator("tbody tr td:first-child");
  const self = table.getByRole("columnheader", { name: "Self", exact: true });
  // The next visible column depends on how much room the operator details leave for the table.
  const nextSort = table.getByRole("columnheader").filter({ has: page.getByRole("button") }).nth(1);
  await expect(self).toHaveAttribute("aria-sort", "descending");
  const initial = await operators.allTextContents();
  await main.locator(".ops-scroll").focus();
  await page.keyboard.press("Tab");
  await expect(self.getByRole("button")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(self).toHaveAttribute("aria-sort", "ascending");
  await expect(operators).not.toHaveText(initial);
  await page.keyboard.press("Space");
  await expect(self).toHaveAttribute("aria-sort", "descending");
  await expect(operators).toHaveText(initial);
  await page.keyboard.press("Tab");
  await expect(nextSort.getByRole("button")).toBeFocused();
  await page.keyboard.press("Enter");
  await expect(nextSort).toHaveAttribute("aria-sort", "descending");
  await expect(self).toHaveAttribute("aria-sort", "none");
  await expect(nextSort.getByRole("button")).toBeFocused();
});

test("The plan catalogue keeps its format rows and sample labels in product order", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await page.keyboard.press("7");
  await expect(section(page)).toHaveText("Plans");
  const names = ["SQL Server", "PostgreSQL", "TimescaleDB", "YugabyteDB", "MySQL", "MariaDB", "SQLite", "ClickHouse"];
  await expect(page.locator(".formats .format-row > b")).toHaveText(names);
  await expect(page.locator(".welcome-samples button")).toHaveText(names);
});

test("An unsupported comparison offers the same sample labels in product order", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await page.evaluate(async () => {
    const apiModule = "/src/lib/api.ts";
    const { api } = await import(apiModule);
    const client = await api();
    client.diffPlans = async () => { throw { code: "unsupported", message: "These saved plans cannot be compared.", hint: null }; };
  });
  await page.keyboard.press("7");
  await page.getByRole("button", { name: "PostgreSQL PostgreSQL", exact: true }).click();
  await expect(page.locator(".cmp-samples button")).toHaveText([
    "SQL Server", "PostgreSQL", "TimescaleDB", "YugabyteDB", "MySQL", "MariaDB", "SQLite", "ClickHouse",
  ]);
});

test("comparison retires a slow result on swap, retries the selected pair and keeps keyboard control", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await page.evaluate(async () => {
    const apiModule = "/src/lib/api.ts";
    const { api } = await import(apiModule);
    const client = await api();
    const compare = client.diffPlans;
    let attempts = 0;
    client.diffPlans = async (...args: Parameters<typeof compare>) => {
      attempts += 1;
      if (attempts === 1) {
        document.body.dataset.comparison = "started";
        await new Promise<void>((resolve) => window.addEventListener("release-comparison", () => resolve(), { once: true }));
        document.body.dataset.comparison = "retired";
        throw { code: "internal", message: "Stale comparison", hint: null };
      }
      if (attempts === 2) throw { code: "internal", message: "Comparison paused", hint: "Check the selected pair" };
      return compare(...args);
    };
  });

  await page.keyboard.press("7");
  await page.getByRole("button", { name: "PostgreSQL PostgreSQL", exact: true }).click();
  await expect(page.locator("body")).toHaveAttribute("data-comparison", "started");
  await page.keyboard.press("x");
  const comparison = page.locator(".plans-compare");
  await expect(comparison.getByRole("alert")).toContainText("Comparison paused");
  await expect(comparison.getByRole("alert")).toContainText("Check the selected pair");
  await page.evaluate(() => window.dispatchEvent(new Event("release-comparison")));
  await expect(page.locator("body")).toHaveAttribute("data-comparison", "retired");
  await expect(comparison.getByRole("alert")).toContainText("Comparison paused");
  await comparison.getByRole("alert").getByRole("button").click();
  const tabs = comparison.locator(".cmp-tabs").getByRole("tab");
  await expect(tabs).toHaveCount(3);
  await tabs.nth(0).focus();
  await page.keyboard.press("ArrowRight");
  await expect(tabs.nth(1)).toBeFocused();
  await expect(tabs.nth(1)).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("p");
  await expect(tabs.nth(2)).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("c");
  await page.keyboard.press("j");
  await expect(comparison.locator(".cmp-change.on")).toHaveCount(1);
  await expect(comparison.getByRole("alert")).toHaveCount(0);
});
