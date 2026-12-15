import { expect, test } from "@playwright/test";
import english from "../../locales/en.json" with { type: "json" };
import { openConnection, waitForReport } from "./demo";
test("Health omits client acquisition accounting from the user-facing dashboard", async ({
  page,
}) => {
  await openConnection(page, "mssql-demo");
  await waitForReport(page);
  await page.evaluate(
    async ({ storePath, fixturePath }) => {
      const { getState, setState, setShared } = await import(storePath) as typeof import("./report-store");
      const { currentAcquisition } = (await import(fixturePath)) as typeof import("../src/test/provider-acquisition");
      const current = getState().report;
      if (current.status !== "ready") throw new Error("ready demo report");
      const report = structuredClone(current.report);
      setShared(report, { kind: "provider_acquisition", body: currentAcquisition(12) });
      setState({ report: { ...current, report } });
    },
    { storePath: "/e2e/report-store.ts", fixturePath: "/src/test/provider-acquisition.ts" },
  );
  await page.locator('[data-tile="health"]').click();
  await expect(page.getByRole("region", { name: english["view.provider_acquisition.title"], exact: true })).toHaveCount(0);
});
