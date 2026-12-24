import { expect, test, type Page } from "@playwright/test";
import { openConnection, waitForReport } from "./demo";

const paths = { apiPath: "/src/lib/api.ts", storePath: "/src/lib/store.ts" };
declare global {
  interface Window { measuredOn: string[]; releaseClient: () => Promise<void> }
}

/** Ask to measure a query's run while the client is still loading, and record the server each run is sent to. */
async function measureWhileLoading(page: Page) {
  await openConnection(page, "mssql-demo");
  await waitForReport(page);
  await page.evaluate(async ({ apiPath, storePath }) => {
    const { api, applyApiLanguage } = await import(apiPath) as typeof import("../src/lib/api");
    const { getState, setState } = await import(storePath) as typeof import("../src/lib/store");
    const client = await api();
    window.measuredOn = [];
    client.lastActualPlan = async () => { throw { code: "unsupported", message: "No actual run was kept", hint: null }; };
    client.explain = async (target) => {
      window.measuredOn.push(target.preference_scope);
      throw { code: "query_failed", message: "Measured", hint: null };
    };
    const { report } = getState();
    if (report.status !== "ready") throw new Error("expected fixture report");
    const query = report.report.snapshot.workload!.queries.find(({ text }) => !text.includes("@"))!;
    localStorage.setItem("culprit.query.tab", "plan");
    setState({ view: "queries", query: query.id });
    // The client isn't ready until the language it was last asked for is applied.
    const applied = Promise.withResolvers<void>();
    const { setLanguage } = client;
    window.releaseClient = async () => { client.setLanguage = setLanguage; applied.resolve(); await api(); };
    client.setLanguage = () => applied.promise;
    Object.assign(window, { holdClient: () => { void applyApiLanguage("fr"); } });
  }, paths);
  await page.getByRole("tab", { name: "Last run", exact: true }).click();
  const measure = page.getByRole("button", { name: /^Measure/ });
  await expect(measure).toBeVisible();
  await page.evaluate(() => { (window as unknown as { holdClient: () => void }).holdClient(); });
  await measure.click();
  await expect(page.locator(".plan-skeleton")).toBeVisible();
}

const release = (page: Page) => page.evaluate(async () => {
  await window.releaseClient();
  await new Promise((done) => { setTimeout(done, 100); });
  return window.measuredOn;
});

test("a measured run never follows a connection's name to another server", async ({ page }) => {
  await measureWhileLoading(page);
  await page.evaluate(async (storePath) => {
    const { getState, setState } = await import(storePath) as typeof import("../src/lib/store");
    setState({ connections: getState().connections.map((row) => row.name === "mssql-demo" ? { ...row, preference_scope: "another server" } : row) });
  }, paths.storePath);
  // The move closes the connection. Opening the name again shows the other server.
  await page.getByRole("complementary").getByRole("button", { name: /^mssql-demo \d+$/ }).click();
  await expect.poll(() => page.evaluate(async (storePath) => {
    const { shownConnection } = await import(storePath) as typeof import("../src/lib/store");
    return shownConnection("mssql-demo").preference_scope;
  }, paths.storePath)).toBe("another server");
  expect(await release(page)).toEqual([]);
});

test("a measured run is sent to the server it was asked for on", async ({ page }) => {
  await measureWhileLoading(page);
  expect(await release(page)).toEqual(["demo-mssql-demo"]);
});

test("a measured run isn't sent once its view is gone", async ({ page }) => {
  await measureWhileLoading(page);
  await page.getByRole("tab", { name: "Estimated", exact: true }).click();
  expect(await release(page)).toEqual([]);
});
