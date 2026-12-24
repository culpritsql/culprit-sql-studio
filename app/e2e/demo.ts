import { type Page, expect } from "@playwright/test";
import type { State } from "../src/lib/store";

/** Open the demo and one of its connections, by name, from the sidebar. */
export async function openConnection(page: Page, name: string) {
  await page.goto("/");
  await switchConnection(page, name);
}

/** Switch through the sidebar without restarting the current workspace. */
export async function switchConnection(page: Page, name: string) {
  await page.getByRole("complementary").getByRole("button", { name: new RegExp(`^${name} \\d+$`) }).click();
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Dashboard");
}

/** Fixture injection owns a settled report so the initial background scan cannot replace its evidence. A wait that runs
 * out says what the page was doing instead. */
export async function waitForReport(page: Page) {
  await expect.poll(async () => page.evaluate(async (path) => {
    const { getState } = await import(path) as { getState: () => State };
    const { active, connections, report } = getState();
    if (report.status === "ready" && !report.scanning) return "ready";
    return `${report.status}${report.status === "ready" ? ", scanning" : ""}, ${active ?? "nothing"} open of ${connections.length}`;
  }, "/src/lib/store.ts")).toBe("ready");
}

/** The open section, by its title. */
export function section(page: Page) {
  return page.getByRole("heading", { level: 1 });
}

/** Theme and language wait behind the sidebar's Settings button; this opens it unless it is open. */
export async function openSettings(page: Page) {
  const trigger = page.locator(".sidebar-settings");
  if (await trigger.getAttribute("aria-expanded") !== "true") await trigger.click();
  await expect(page.locator(".language-select")).toBeVisible();
}

/** Choose the interface language in the Settings popover, then close it so keys reach the view again. */
export async function chooseLanguage(page: Page, code: string) {
  await openSettings(page);
  await page.locator(".language-select").selectOption(code);
  await page.keyboard.press("Escape");
  await expect(page.locator(".language-select")).toHaveCount(0);
}

/**
 * Change the interface language while a dialog covers the sidebar's Settings, as a change from another window
 * would: the same call the Settings picker makes, so the open dialog rereads in place.
 */
export async function changeLanguageUnderDialog(page: Page, code: string) {
  await page.evaluate(async ({ path, code }) => {
    const { chooseLanguage } = (await import(path)) as typeof import("../src/lib/language-choice");
    chooseLanguage(code);
  }, { path: "/src/lib/language-choice.ts", code });
  await expect(page.locator("html")).toHaveAttribute("lang", code);
}

/** One of a saved connection's actions, from the ⋯ menu on its card on the connections page. */
export async function cardAction(page: Page, connection: string, action: string | RegExp) {
  const label = `More actions for ${connection}`;
  await page.getByRole("button", { name: label, exact: true }).click();
  await page.getByRole("menu", { name: label, exact: true }).getByRole("menuitem", { name: action, ...(typeof action === "string" && { exact: true }) }).click();
}
