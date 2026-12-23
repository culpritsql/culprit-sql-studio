import { expect, test } from "@playwright/test";
import english from "../../locales/en.json" with { type: "json" };
import { openConnection, waitForReport } from "./demo";
import { openAbout } from "./evidence";

test("retained page history disclosure preserves local clock, no fake health and native statuses", async ({ page }) => {
  await openConnection(page, "mssql-demo");
  await waitForReport(page);
  await page.evaluate(async ({ storePath, fixturePath }) => {
    const { getState, setState, replaceSection } = await import(storePath) as typeof import("./report-store");
    const { sectionValue, suspectPageHistoryReport } = await import(fixturePath) as typeof import("../src/test/suspect-pages");
    const state = getState();
    if (state.report.status !== "ready") throw new Error("Settled report required");
    const history = suspectPageHistoryReport();
    history.body.values = history.body.values.map(entry => entry.key === "database"
      ? sectionValue("database", entry.label.text, { kind: "private", identity: "database-name", value: "<img src=x onerror=alert(1)>🧪" })
      : entry);
    const report = structuredClone(state.report.report);
    replaceSection(report, { kind: "generic", ...history });
    setState({ report: { ...state.report, report } });
  }, { storePath: "/e2e/report-store.ts", fixturePath: "/src/test/suspect-pages.ts" });
  await page.locator('[data-tile="health"]').click();
  const section = page.getByRole("region", { name: english["view.suspect_pages.title"] });
  const disclosure = section.locator("details.about-fold");
  await expect(disclosure).not.toHaveAttribute("open", "");
  await openAbout(section);
  await expect(disclosure).toHaveAttribute("open", "");
  await expect(section.getByText("<img src=x onerror=alert(1)>🧪", { exact: true })).toBeVisible();
  await expect(section.locator("img")).toHaveCount(0);
  await expect(section.getByText(english["view.suspect_pages.limit.incarnation"], { exact: true })).toBeVisible();
});
