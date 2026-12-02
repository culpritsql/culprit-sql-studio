import { expect, test } from "@playwright/test";
import { join } from "node:path";

const fixture = "/e2e/engine-registry-fixture.tsx";
const screenshotDir = process.env.CULPRIT_UI_SHOTS;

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
