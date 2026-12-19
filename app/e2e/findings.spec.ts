import { expect, test, type Page } from "@playwright/test";
import { openConnection, section, switchConnection, waitForReport } from "./demo";

test("A finding opens in place with its evidence, its fix and how to verify it", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await page.keyboard.press("2");
  await expect(section(page)).toHaveText("Findings");

  await page.getByRole("button", { name: /^orders is read in full to find rows by customer_id/ }).click();
  const main = page.getByRole("main");
  await expect(main.getByRole("heading", { name: "orders is read in full to find rows by customer_id" })).toBeVisible();
  for (const part of [/^Affected queries/, /^Fix/, "How to verify"]) {
    await expect(main.getByRole("heading", { name: part })).toBeVisible();
  }
});

test("The filter narrows the findings as you type", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await page.keyboard.press("2");
  const largeResult = page.getByRole("button", { name: /^A read from orders returns/ });
  const fullRead = page.getByRole("button", { name: /^orders is read in full/ });
  await expect(largeResult).toBeVisible();
  await expect(fullRead).toBeVisible();

  await page.getByRole("main").getByPlaceholder("Filter").fill("returns");
  await expect(largeResult).toBeVisible();
  await expect(fullRead).toBeHidden();
});

async function findSharedIndex(page: Page) {
  await page.keyboard.press("2");
  await expect(section(page)).toHaveText("Findings");
  // The full stable ID occurs on both SQL Server targets and on MySQL.
  await page.getByRole("main").getByPlaceholder("Filter").fill("duplicate-index:shop.orders.ix_orders_status");
}

test("Dismissing a finding with D survives reload and leaves the same ID on other targets alone", async ({ page }) => {
  const staging = "mssql-demo-staging";
  await openConnection(page, staging);
  await waitForReport(page);
  const low = page.locator(".dash-sevbar-legend").getByText(/\d+ low/);
  const before = Number.parseInt(await low.innerText(), 10);
  const row = page.getByRole("button", { name: /^ix_orders_status is covered/ });
  const showDismissed = page.getByRole("button", { name: "Show 1 dismissed", exact: true });
  const dismiss = page.getByRole("main").getByRole("button", { name: "Dismiss", exact: true });

  await findSharedIndex(page);
  await row.click();
  await expect(dismiss).toBeVisible();
  await page.keyboard.press("d");
  await expect(showDismissed).toBeVisible();
  await expect(row).toHaveCount(0);
  await page.keyboard.press("1");
  await expect(low).toHaveText(`${before - 1} low`);
  await expect(page.getByText("1 dismissed finding is left out here.")).toBeVisible();

  for (const other of ["mssql-demo", "mysql-demo"]) {
    await switchConnection(page, other);
    await waitForReport(page);
    await findSharedIndex(page);
    await row.click();
    await expect(dismiss).toBeVisible();
    await expect(showDismissed).toHaveCount(0);
  }

  await switchConnection(page, staging);
  await page.reload();
  await waitForReport(page);
  await expect(low).toHaveText(`${before - 1} low`);
  await findSharedIndex(page);
  await expect(showDismissed).toBeVisible();
  await expect(row).toHaveCount(0);
  await showDismissed.click();
  await row.click();
  await page.getByRole("button", { name: "Restore", exact: true }).click();
  await expect(dismiss).toBeVisible();
  await page.keyboard.press("1");
  await expect(low).toHaveText(`${before} low`);
});

test("Find a table narrows the tables as you type, and Enter opens the one chosen", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await page.keyboard.press("5");
  await expect(section(page)).toHaveText("Schema");

  const find = page.getByRole("combobox", { name: "Find a table" });
  await find.fill("cust");
  await expect(page.getByRole("listbox", { name: "Tables" }).getByRole("option")).toHaveCount(1);
  await find.press("Enter");
  await expect(page.getByRole("main").getByRole("heading", { name: "public.customers" })).toBeVisible();

  // Its detail tabs follow the arrow keys, Home and End, and only the chosen one is a Tab stop.
  const details = page.getByRole("tablist", { name: "Table details" });
  const tabs = details.getByRole("tab");
  const chosen = details.getByRole("tab", { selected: true });
  await chosen.focus();
  const first = await chosen.textContent();
  await page.keyboard.press("ArrowRight");
  await expect(chosen).not.toHaveText(first ?? "");
  await expect(chosen).toBeFocused();
  await page.keyboard.press("End");
  await expect(tabs.last()).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("Home");
  await expect(tabs.first()).toHaveAttribute("aria-selected", "true");
  await expect(details.locator('[role="tab"][tabindex="0"]')).toHaveCount(1);
});
