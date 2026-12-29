import type { EngineReport } from "../src/gen/EngineReport";
import type { Observation } from "../src/gen/Observation";
import type { SourceOutcome } from "../src/gen/SourceOutcome";
import type { DetailKind } from "../src/test/health-report";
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
  }, "/src/lib/store.ts"), { intervals: [50] }).toBe("ready");
}

const readsEvery = {
  live: { path: "/src/lib/use-live-sessions.ts", name: "LIVE_REFRESH_MS" },
  progress: { path: "/src/lib/use-session-progress.ts", name: "PROGRESS_REFRESH_MS" },
};

/** Move the page's clock on to its next read of the server. The test has to install the clock before it opens the page. */
export async function nextRead(page: Page, of: keyof typeof readsEvery) {
  await page.clock.runFor(await page.evaluate(async ({ path, name }) => (await import(path))[name] as number, readsEvery[of]));
}

interface SourceReport {
  source: SourceOutcome;
  observations: Observation[];
  replace: DetailKind[];
  detail: EngineReport | null;
}

/** Pass the entire fixture across the Playwright boundary. The browser only owns the running report. */
export async function showSourceReport(page: Page, fixture: SourceReport) {
  await waitForReport(page);
  await page.evaluate(async ({ path, fixture }) => {
    const { getState, setState, removeDetail, setOwn } = await import(path) as typeof import("./report-store");
    const state = getState();
    if (state.report.status !== "ready") throw new Error("A ready fixture report is required");
    const report = structuredClone(state.report.report);
    const snapshot = report.snapshot;
    if (!snapshot.scan_request) throw new Error("The fixture scan options must be present");
    snapshot.scan_request.optional_sources = [fixture.source.source];
    snapshot.pressure = null;
    snapshot.resources = [];
    snapshot.observations = fixture.observations;
    snapshot.sources = [fixture.source];
    removeDetail(report, ...fixture.replace);
    if (fixture.detail) setOwn(report, fixture.detail);
    setState({ report: { ...state.report, report } });
  }, { path: "/e2e/report-store.ts", fixture });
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
