import { expect, test } from "@playwright/test";
import english from "../../locales/en.json" with { type: "json" };
import { openConnection, waitForReport } from "./demo";

test("properties stay compact until disclosed and preserve partial unknown native codes", async ({ page }, testInfo) => {
  await openConnection(page, "mssql-demo"); await waitForReport(page);
  const expectedFields = await page.evaluate(async ({ storePath, fixturePath }) => {
    const { getState, setState, ownReport, setOwn } = await import(storePath) as typeof import("./report-store");
    const { databasePropertiesHealthReport } = await import(fixturePath);
    const state = getState(); if (state.report.status !== "ready") throw new Error("A settled report is required");
    const report = structuredClone(state.report.report); const fixture = databasePropertiesHealthReport();
    const properties = ownReport(fixture, "mssql", "database_properties")!;
    properties.fields[0]!.native_description = "<img src=x onerror=alert(1)>";
    setOwn(report, { engine: "mssql", report: { kind: "database_properties", body: properties } });
    report.snapshot.sources = fixture.snapshot.sources;
    setState({ report: { ...state.report, report } });
    return properties.fields.length;
  }, { storePath: "/e2e/report-store.ts", fixturePath: "/src/test/database-properties.ts" });
  await page.locator('[data-tile="health"]').click();
  const region = page.getByRole("region", { name: english["view.database_properties.title"], exact: true });
  await expect(region).toBeVisible(); await expect(region.locator("article")).toHaveCount(0);
  await region.screenshot({ path: testInfo.outputPath("properties-folded.png") });
  await region.getByText(english["view.database_properties.details"], { exact: true }).click();
  await expect(region.locator("article")).toHaveCount(expectedFields);
  const catalogState = region.locator("article").filter({
    has: page.getByText(english["view.database_properties.field.catalog_state"], { exact: true }),
  });
  const recoveryTime = region.locator("article").filter({
    has: page.getByText(english["view.database_properties.field.target_recovery_time_seconds"], { exact: true }),
  });
  await expect(catalogState).toHaveCount(1);
  await expect(recoveryTime).toHaveCount(1);
  await expect(region.getByText("2019-12-28T23:10:00.003", { exact: true })).toBeVisible();
  await expect(catalogState.getByText("255", { exact: true })).toBeVisible();
  await expect(catalogState.getByText("<img src=x onerror=alert(1)>", { exact: true })).toBeVisible();
  await expect(recoveryTime.getByText("0", { exact: true })).toBeVisible();
  await expect(region.getByText("2020-01-01T12:00:00.0000001Z", { exact: true })).toBeVisible();
  await expect(catalogState.getByText(english["ui.memory_failures.not_reported"], { exact: true })).toBeVisible();
  await expect(region.locator("img,script,a")).toHaveCount(0);
  await page.setViewportSize({ width: 520, height: 900 });
  await expect(region).toBeVisible();
  expect(await region.evaluate((element) => element.scrollWidth <= element.clientWidth + 1)).toBe(true);
  await region.screenshot({ path: testInfo.outputPath("properties-expanded-narrow.png") });
});
