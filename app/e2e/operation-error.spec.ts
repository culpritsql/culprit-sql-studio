import { expect, test, type Page } from "@playwright/test";
import { nextRead, openConnection, waitForReport } from "./demo";

const message = "Database operation failed: Object missing (code 42P01)";
const marker = "desktop_sample_orders";
const sentence = `Native database detail: relation "${marker}" does not exist`;

test("the editor shows the server sentence and the workspace screenshot hides it", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await page.evaluate(async ({ apiPath, storePath, message, sentence }) => {
    const { api, desktopRejection } = await import(apiPath) as typeof import("../src/lib/api");
    const { openEditor } = await import(storePath) as typeof import("./report-store");
    const client = await api();
    client.run = async () => { throw desktopRejection({ code: "query_failed", message, hint: null }, sentence); };
    openEditor({ kind: "draft", sql: "SELECT 1" });
  }, { apiPath: "/src/lib/api.ts", storePath: "/e2e/report-store.ts", message, sentence });
  await expect(page.locator(".cm-content")).toContainText("SELECT 1");
  await page.getByTitle("Run the selection, or the whole tab").click();
  const detail = page.getByText(sentence, { exact: true });
  await expect(detail).toBeVisible();

  const capture = await page.evaluate(async ({ apiPath, screenshotPath, message }) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const { screenshotWorkspace } = await import(screenshotPath) as typeof import("../src/lib/screenshot");
    const client = await api();
    let inFrame: { detailDisplay: string; publicErrorVisible: boolean } | null = null;
    client.screenshot = async () => {
      const detail = document.querySelector<HTMLElement>(".native-error-detail")!;
      inFrame = {
        detailDisplay: getComputedStyle(detail).display,
        publicErrorVisible: detail.parentElement!.innerText.includes(message),
      };
    };
    await screenshotWorkspace();
    return inFrame;
  }, { apiPath: "/src/lib/api.ts", screenshotPath: "/src/lib/screenshot.ts", message });
  expect(capture).toEqual({ detailDisplay: "none", publicErrorVisible: true });
  await expect(detail).toBeVisible();
  expect(await page.evaluate(() => JSON.stringify(localStorage))).not.toContain(marker);
});

type Calls = { askedFor?: boolean; reportId?: string }[];
type ProbeWindow = typeof window & { nativeDetailCalls: Calls; settleScan?: () => void };
const paths = { apiPath: "/src/lib/api.ts", storePath: "/src/lib/store.ts" };

async function installFailedScan(page: Page, deferred = false) {
  await page.evaluate(async ({ apiPath, adapterPath, message, sentence, deferred }) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const { desktopReports } = await import(adapterPath) as typeof import("../src/lib/api/reports");
    const probe = window as ProbeWindow;
    probe.nativeDetailCalls = [];
    (await api()).scan = desktopReports(async <T>(command: string, args?: Record<string, unknown>) => {
      if (command !== "scan") throw new Error(command);
      const askedFor = args?.askedFor === true;
      probe.nativeDetailCalls.push({ askedFor });
      if (deferred) await new Promise<void>((resolve) => { probe.settleScan = resolve; });
      return {
        kind: "failed", error: { code: "query_failed", message, hint: null }, acquisition: { kind: "unavailable", reason: "fixture" },
        ...(askedFor ? { native_detail: sentence } : {}),
      } as T;
    }).scan;
  }, { ...paths, adapterPath: "/src/lib/api/reports.ts", message, sentence, deferred });
}

const ipcCalls = (page: Page) => page.evaluate(() => (window as ProbeWindow).nativeDetailCalls);

test("a cached connection's refresh is public and the explicit scan opts in at the command", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await installFailedScan(page);
  await page.getByRole("complementary").getByRole("button", { name: /^mssql-demo \d+$/ }).click();
  const notice = page.locator(".saved-scan-notice");
  await expect(notice).toBeVisible();
  await expect.poll(() => ipcCalls(page)).toEqual([{ askedFor: false }]);
  await notice.locator("summary").first().click();
  await expect(notice).toContainText(message);
  await expect(notice.getByText(sentence, { exact: true })).toHaveCount(0);
  await page.locator(".scan-status").click();
  await expect.poll(() => ipcCalls(page)).toEqual([{ askedFor: false }, { askedFor: true }]);
  await expect(notice).toBeVisible();
  if (!(await notice.evaluate((node) => (node as HTMLDetailsElement).open))) await notice.locator("summary").first().click();
  await expect(notice.getByText(sentence, { exact: true })).toBeVisible();
});

test("a failed scan leaves the public notice when navigating from Dashboard to another report view", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await installFailedScan(page);
  await page.locator(".scan-status").click();
  const notice = page.locator(".saved-scan-notice");
  await notice.locator("summary").first().click();
  await expect(notice.getByText(sentence, { exact: true })).toBeVisible();
  const retained = await page.evaluate(async (storePath) => {
    const { getState } = await import(storePath) as typeof import("../src/lib/store");
    return JSON.stringify(getState().report);
  }, paths.storePath);
  expect(retained).toContain(message);
  expect(retained).not.toContain(marker);
  await page.keyboard.press("3");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Queries");
  await expect(notice).toContainText(message);
  await expect(notice.getByText(sentence, { exact: true })).toHaveCount(0);
});

test("leaving and returning to the scan's view before settlement does not revive its sentence", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await installFailedScan(page, true);
  await page.locator(".scan-status").click();
  await expect.poll(() => ipcCalls(page)).toEqual([{ askedFor: true }]);
  await page.keyboard.press("3");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Queries");
  await page.keyboard.press("1");
  await expect(page.getByRole("heading", { level: 1 })).toHaveText("Dashboard");
  await page.evaluate(() => (window as ProbeWindow).settleScan?.());
  const notice = page.locator(".saved-scan-notice");
  await notice.locator("summary").first().click();
  await expect(notice).toContainText(message);
  await expect(notice.getByText(sentence, { exact: true })).toHaveCount(0);
});

test("Live admission comes from Resume and is consumed before the next poll", async ({ page }) => {
  await page.clock.install();
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  const backgroundMessage = "Database operation failed: Timeout (code 57014)";
  await page.evaluate(async ({ apiPath, adapterPath, message, sentence, backgroundMessage }) => {
    const { api, desktopRejection } = await import(apiPath) as typeof import("../src/lib/api");
    const { desktopActivity } = await import(adapterPath) as typeof import("../src/lib/api/activity");
    const probe = window as ProbeWindow;
    probe.nativeDetailCalls = [];
    (await api()).live = desktopActivity(async (command, args) => {
      if (command !== "live") throw new Error(command);
      const askedFor = args?.askedFor === true;
      probe.nativeDetailCalls.push({ askedFor });
      throw desktopRejection({ code: "query_failed", message: askedFor ? message : backgroundMessage, hint: null }, askedFor ? sentence : undefined);
    }).live;
  }, { ...paths, adapterPath: "/src/lib/api/activity.ts", message, sentence, backgroundMessage });
  await page.keyboard.press("4");
  const alert = page.locator(".live-calm.error");
  await expect(alert).toContainText(backgroundMessage);
  expect((await ipcCalls(page))[0]).toEqual({ askedFor: false });
  await expect(alert.getByText(sentence, { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: /Pause/ }).click();
  await page.getByRole("button", { name: /Resume/ }).click();
  await expect(alert.getByText(sentence, { exact: true })).toBeVisible();
  expect((await ipcCalls(page)).at(-1)).toEqual({ askedFor: true });
  await nextRead(page, "live");
  await expect(alert).toContainText(backgroundMessage);
  expect((await ipcCalls(page)).at(-1)).toEqual({ askedFor: false });
  await expect(alert.getByText(sentence, { exact: true })).toHaveCount(0);
});

test("an explicit plan read opts in for its report and a replacement report remounts in background", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await page.evaluate(async ({ apiPath, storePath, adapterPath, message, sentence }) => {
    const { api, desktopRejection } = await import(apiPath) as typeof import("../src/lib/api");
    const { getState, setState } = await import(storePath) as typeof import("../src/lib/store");
    const { desktopPlans } = await import(adapterPath) as typeof import("../src/lib/api/plans");
    const probe = window as ProbeWindow;
    probe.nativeDetailCalls = [];
    (await api()).queryPlan = desktopPlans(async (command, args) => {
      if (command !== "query_plan") throw new Error(command);
      const reportId = String(args?.reportId);
      const askedFor = args?.askedFor === true;
      probe.nativeDetailCalls.push({ askedFor, reportId });
      throw desktopRejection({ code: "query_failed", message: `${message} ${reportId}`, hint: null }, askedFor ? sentence : undefined);
    }).queryPlan;
    const state = getState().report;
    if (state.status !== "ready") throw new Error("expected fixture report");
    const report = structuredClone(state.report);
    const query = report.snapshot.workload?.queries[0];
    if (!query) throw new Error("expected fixture query");
    query.plan = null;
    query.plan_history = undefined;
    report.snapshot.id = "initial-plan-report";
    localStorage.setItem("culprit.query.tab", "summary");
    setState({ view: "queries", query: query.id, report: { ...state, report } });
  }, { ...paths, adapterPath: "/src/lib/api/plans.ts", message, sentence });
  await page.getByRole("tab", { name: /^Plan/ }).click();
  await expect(page.getByText(sentence, { exact: true })).toBeVisible();
  await expect.poll(() => ipcCalls(page)).toEqual([{ askedFor: true, reportId: "initial-plan-report" }]);
  await page.evaluate(async (storePath) => {
    const { getState, setState } = await import(storePath) as typeof import("../src/lib/store");
    const state = getState().report;
    if (state.status !== "ready") throw new Error("expected fixture report");
    const report = structuredClone(state.report);
    report.snapshot.id = "replacement-plan-report";
    setState({ report: { ...state, report } });
  }, paths.storePath);
  await expect(page.getByText(`${message} replacement-plan-report`, { exact: false })).toBeVisible();
  await expect.poll(() => ipcCalls(page)).toEqual([
    { askedFor: true, reportId: "initial-plan-report" }, { askedFor: false, reportId: "replacement-plan-report" },
  ]);
  await expect(page.getByText(sentence, { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Try again" }).click();
  await expect(page.getByText(sentence, { exact: true })).toBeVisible();
  expect((await ipcCalls(page)).at(-1)).toEqual({ askedFor: true, reportId: "replacement-plan-report" });
});

test("claiming an editor tab retires its previous sentence before confirmation and after cancel", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await page.evaluate(async ({ apiPath, storePath, message, sentence }) => {
    const { api, desktopRejection } = await import(apiPath) as typeof import("../src/lib/api");
    const { getState, openEditor, setState } = await import(storePath) as typeof import("./report-store");
    (await api()).run = async (_name, _sql, _limit, askedFor) => {
      throw desktopRejection({ code: "query_failed", message, hint: null }, askedFor ? sentence : undefined);
    };
    setState({
      connections: getState().connections.map((connection) => connection.name === "pg-demo"
        ? { ...connection, environment: "production" } : connection),
    });
    openEditor({ kind: "draft", sql: "SELECT 1" });
  }, { ...paths, storePath: "/e2e/report-store.ts", message, sentence });
  await expect(page.locator(".cm-content")).toContainText("SELECT 1");
  const run = page.getByTitle("Run the selection, or the whole tab");
  const detail = page.getByText(sentence, { exact: true });
  await run.click();
  await expect(detail).toBeVisible();
  await page.evaluate(async (apiPath) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const client = await api();
    const check = client.checkStatement;
    client.prepareRunApproval = async () => "fixture-approval";
    client.checkStatement = async (engine, sql) => ({ ...await check(engine, sql), reads_only: false, problem: null });
  }, paths.apiPath);
  await run.click();
  const dialog = page.getByRole("alertdialog");
  await expect(dialog).toBeVisible();
  await expect(detail).toHaveCount(0);
  await dialog.getByRole("button", { name: "Cancel" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(detail).toHaveCount(0);
  await expect(page.getByText(message, { exact: true })).toBeVisible();
});
