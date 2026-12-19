import { expect, test } from "@playwright/test";
import english from "../../locales/en.json" with { type: "json" };
import { openConnection, waitForReport } from "./demo";

test("captured CDC enrollment is a folded header tag and resets when the selected table observation changes", async ({ page }, info) => {
  await openConnection(page, "mssql-demo");
  await waitForReport(page);
  for (const tracked of [true, false, null]) {
    await page.evaluate(async ({ path, tracked }) => {
      const { getState, openSchema, setState } = await import(path) as typeof import("./report-store");
      const current = getState().report;
      if (current.status !== "ready") throw new Error("The owned demo report must be ready");
      const report = structuredClone(current.report);
      const table = report.snapshot.tables[0]!;
      table.mssql = {
        full_text: null,
        storage_configuration: null,
        temporal_configuration: null,
        heap_configuration: null,
        tracked_by_cdc: tracked,
      };
      setState({ report: { ...current, report } });
      openSchema({ kind: "table", key: `${table.schema}.${table.name}` });
    }, { path: "/e2e/report-store.ts", tracked });
    const panel = page.locator(".td-head details.tag-details").filter({ has: page.getByText(english["view.table_cdc.title"], { exact: true }) });
    // Only a tracked table carries the tag; untracked and unknown enrollment show nothing.
    if (tracked !== true) {
      await expect(panel).toHaveCount(0);
      continue;
    }
    await expect(panel.locator(":scope > summary")).toHaveText(english["ui.table_tags.cdc"]);
    await expect(panel).not.toHaveAttribute("open");
    await panel.locator(":scope > summary").focus();
    await page.keyboard.press("Enter");
    await expect(panel.locator("dd")).toHaveText(english["ui.common.yes"]);
    await expect(panel.getByText(english["view.table_cdc.qualification"], { exact: true })).toBeVisible();
    await panel.screenshot({ path: info.outputPath("table-cdc-desktop.png") });
  }
});
