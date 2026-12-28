import { expect, test, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { chooseLanguage } from "./demo";
import type { Changes } from "../src/lib/report-events";
import type { ApprovalRequest } from "../src/gen/ApprovalRequest";
import type { ConnectionInfo } from "../src/gen/ConnectionInfo";
import type { Dashboard } from "../src/gen/Dashboard";
import type { DashboardLive } from "../src/gen/DashboardLive";
import type { Report } from "../src/gen/Report";
import type { SignInEvent } from "../src/gen/SignInEvent";
import type { WaitsReport } from "../src/gen/WaitsReport";

type Call = { command: string; args: Record<string, unknown> };
type Harness = { calls: Call[]; unexpected: string[]; approvals: ApprovalRequest[]; signIn: (event: SignInEvent) => number };
declare global {
  interface Window {
    desktopTransport: Harness;
    waitForSavedConnections?: () => Promise<void>;
  }
}

function fixture<T>(path: string): T {
  return JSON.parse(readFileSync(`../fixtures/${path}.json`, "utf8"));
}

const name = "mssql-demo";
const report = fixture<Report>(`demo/${name}.report`);
const { snapshot, summary } = report;
const dashboard = fixture<Record<typeof name, Dashboard>>("dashboard.sample")[name];
const live = fixture<Record<typeof name, { "[]": DashboardLive }>>("dashboard-live.sample")[name]["[]"];
const changes = fixture<Record<typeof name, Changes>>("changes.sample")[name];
const { reports: { [name]: waits } } = fixture<{ reports: Record<typeof name, WaitsReport> }>("waits.sample");
const connection: ConnectionInfo = {
  name, engine: snapshot.server.engine, environment: snapshot.environment,
  host: "localhost", port: 1433, database: snapshot.server.database, user: null, auth: "password",
  preference_scope: "desktop-fixture", has_secret: true, display: snapshot.server.database, agent_access: "off", query_log: null,
  last_report: {
    format: snapshot.format, id: snapshot.id, taken_at: snapshot.taken_at,
    opportunities: summary.opportunities, headline: summary.headline, takeaway: summary.takeaway ?? null,
    product: snapshot.server.product, no_workload: null, window_minutes: null,
  },
};

/** Keep application startup, the real desktop adapters and Tauri's invoke/listen bindings on the request path. */
async function openDesktop(page: Page, options: { environment?: ConnectionInfo["environment"]; retryDialogs?: boolean } = {}) {
  const pageErrors: string[] = [];
  page.on("pageerror", (e) => pageErrors.push(e.message));
  await page.addInitScript(({ report, dashboard, live, changes, waits, connection, retryDialogs }) => {
    const calls: Call[] = [];
    const unexpected: string[] = [];
    const approvals: ApprovalRequest[] = [];
    let failSubscription = retryDialogs;
    let failHeartbeat = retryDialogs;
    const callbacks = new Map<number, (event: unknown) => void>();
    const subscriptions = new Map<number, string>();
    const mark = { id: "Deploy:Blue", at: changes.recent.start, created_at: changes.recent.start, by: "app", text: "Blue release" };
    const event = {
      id: "opaque", mark_id: mark.id, source: "mark", kind: "mark", action: null, at: mark.at,
      after: null, until: null, title: { text: mark.text }, detail: null, table: null, object: null,
      minor: false, by: mark.by, job_execution: null,
    };
    let nextId = 1;
    let removed = false;
    const invoke = async (command: string, args: Record<string, unknown> = {}) => {
      calls.push({ command, args });
      switch (command) {
        case "plugin:event|listen":
          if (failSubscription && args.event === "entra-sign-in") {
            failSubscription = false;
            throw new Error("Sign-in events temporarily unavailable");
          }
          subscriptions.set(Number(args.handler), String(args.event));
          return args.handler;
        case "plugin:event|unlisten":
          callbacks.delete(Number(args.eventId));
          return;
        case "set_language": return true;
        case "connections":
          await window.waitForSavedConnections?.();
          return [connection];
        case "parse_connection": throw { code: "invalid_input", message: "Incomplete draft", hint: null };
        case "pending_approvals":
          if (failHeartbeat) {
            failHeartbeat = false;
            throw new Error("Approval queue temporarily unavailable");
          }
          return [...approvals];
        case "decide_approval":
          approvals.splice(0, 1);
          return;
        case "check_update": return null;
        case "latest_report": return report;
        case "scan": return { kind: "complete", report };
        case "waits": return waits;
        case "dashboard": return [dashboard, "saved binding"];
        case "dashboard_live": return live;
        case "events": return { connection: connection.name, ...args.request as object, events: [], notes: [] };
        case "cloud": throw { code: "unsupported", message: "There are no cloud measurements.", hint: null };
        case "changes": return { ...changes, events: removed ? [] : [event] };
        case "unmark":
          removed = true;
          return mark;
        case "open_sign_in_page":
        case "cancel_sign_in": return;
        case "catalog": return { databases: [], tables: [], truncated: false };
        case "saved_queries":
        case "warehouse_connections":
        case "lint_sql": return [];
        case "prepare_editor_sql": return { statements: [args.sql], can_open: true };
        case "prepare_run_approval": return "sample approval";
        case "check_statement": return { reads_only: false, verb: "UPDATE", warning: "Check scope", problem: null };
        default:
          unexpected.push(command);
          throw new Error(`Unexpected desktop command: ${command}`);
      }
    };
    const signIn = (payload: SignInEvent) => {
      let delivered = 0;
      for (const [id, event] of subscriptions) {
        if (event !== "entra-sign-in") continue;
        callbacks.get(id)?.({ id, event, payload });
        delivered++;
      }
      return delivered;
    };
    Object.assign(window, {
      desktopTransport: { calls, unexpected, approvals, signIn },
      __TAURI_INTERNALS__: {
        invoke,
        transformCallback(callback: (event: unknown) => void) {
          const id = nextId++;
          callbacks.set(id, callback);
          return id;
        },
      },
      __TAURI_EVENT_PLUGIN_INTERNALS__: {
        unregisterListener: (_event: string, id: number) => subscriptions.delete(id),
      },
    });
  }, { report, dashboard, live, changes, waits, connection: { ...connection, environment: options.environment ?? connection.environment }, retryDialogs: options.retryDialogs ?? false });
  await page.goto("/");
  const sidebar = page.getByRole("complementary");
  await sidebar.getByRole("button", { name: /^mssql-demo \d+$/ }).click();
  await expect(page.locator('[data-tile="now"]')).toBeVisible();
  return async () => {
    expect(await page.evaluate(() => window.desktopTransport.unexpected)).toEqual([]);
    expect(pageErrors).toEqual([]);
  };
}

test("Desktop startup loads the selected report and removes a mark through its original identity", async ({ page }) => {
  const verifyDesktop = await openDesktop(page);
  await expect.poll(() => page.evaluate(() => window.desktopTransport.calls.some(({ command }) => command === "dashboard_live"))).toBe(true);
  await page.keyboard.press("v");
  const remove = page.getByRole("button", { name: "Remove the mark Blue release" });
  await remove.click();
  await expect(remove).toBeHidden();
  const calls = await page.evaluate(() => window.desktopTransport.calls);
  const first = (command: string) => calls.find((call) => call.command === command)?.args;
  expect(calls[0]).toEqual({ command: "set_language", args: { code: "en" } });
  const target = { name, preference_scope: connection.preference_scope };
  expect(first("latest_report")).toMatchObject({ target, windowMinutes: 10080 });
  expect(first("scan")).toMatchObject({ target, windowMinutes: 10080 });
  expect(first("dashboard")).toEqual({ target, reportId: snapshot.id });
  expect(first("dashboard_live")).toEqual({ target, reportId: snapshot.id, binding: "saved binding" });
  expect(first("unmark")).toEqual({ target, id: "Deploy:Blue" });
  await verifyDesktop();
});

test("An untouched desktop restores the last selected connection after a restart", async ({ page }) => {
  const verifyDesktop = await openDesktop(page);
  await page.reload();
  await expect(page.locator('[data-tile="now"]')).toBeVisible();
  expect(await page.evaluate(() => window.desktopTransport.calls.filter(({ command }) => command === "scan"))).toHaveLength(1);
  await verifyDesktop();
});

test("A late startup connection list cannot replace a new draft or start an unwanted scan", async ({ page }) => {
  const verifyDesktop = await openDesktop(page);
  const saved = Promise.withResolvers<void>();
  await page.exposeFunction("waitForSavedConnections", () => saved.promise);
  const input = page.getByLabel("Connection string", { exact: true });
  try {
    await page.reload();
    await page.getByRole("button", { name: /^Connect a database/ }).click();
    await input.fill("orders");
    await expect(page.getByText("Incomplete draft")).toBeVisible();
  } finally {
    saved.resolve();
  }
  await expect(page.getByRole("complementary").getByRole("button", { name: /^mssql-demo \d+$/ })).toBeVisible();
  await expect(input).toHaveValue("orders");
  expect(await page.evaluate(() => window.desktopTransport.calls.map(({ command }) => command))).not.toContain("scan");
  await verifyDesktop();
});

async function promptForSignIn(page: Page) {
  const delivered = await page.evaluate(() => window.desktopTransport.signIn({
    state: "code",
    prompt: { user_code: "TEST-CODE", verification_uri: "https://example.invalid", message: "", expires_in_secs: 300 },
  }));
  expect(delivered).toBe(1);
  return page.getByRole("dialog", { name: "Sign in to Microsoft Entra ID" });
}

test("The desktop sign-in event has one listener and the dialog restores prior focus on cancellation", async ({ page }) => {
  const verifyDesktop = await openDesktop(page);
  const trigger = page.locator('[data-tile="now"]');
  await trigger.focus();
  const dialog = await promptForSignIn(page);
  await expect(dialog.getByRole("button", { name: "Open example.invalid" })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(dialog.getByRole("button", { name: "Close" })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(dialog.getByRole("button", { name: "Copy" })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(trigger).toBeFocused();
  expect(await page.evaluate(() => window.desktopTransport.calls.filter(({ command }) => command === "cancel_sign_in"))).toHaveLength(1);
  await verifyDesktop();
});

test("Desktop prompts recover after startup failures and stay responsive while a language downloads", async ({ page }) => {
  const verifyDesktop = await openDesktop(page, { retryDialogs: true });
  await expect.poll(() => page.evaluate(() => window.desktopTransport.calls.filter(
    ({ command, args }) => command === "plugin:event|listen" && args.event === "entra-sign-in",
  ).length)).toBe(2);

  const french = (url: URL) => url.pathname.endsWith("/locales/fr.json") && !url.searchParams.has("language-meta");
  const release = Promise.withResolvers<void>();
  await page.route(french, async (route) => {
    await release.promise;
    await route.continue();
  });
  try {
    await Promise.all([page.waitForRequest((request) => french(new URL(request.url()))), chooseLanguage(page, "fr")]);
    const signIn = await promptForSignIn(page);
    await signIn.getByRole("button", { name: "Open example.invalid" }).click();
    await signIn.getByRole("button", { name: "Cancel" }).click();
    await expect(signIn).toBeHidden();
    const calls = await page.evaluate(() => window.desktopTransport.calls.map(({ command }) => command));
    expect(calls.filter((command) => command === "open_sign_in_page" || command === "cancel_sign_in")).toEqual(["open_sign_in_page", "cancel_sign_in"]);

    const hash = "a".repeat(64);
    await page.evaluate(({ name, hash }) => {
      window.desktopTransport.approvals.push({
        id: "request-1", connection: name, environment: "development", tool: "run", sql: "select 1",
        hash, client: "Fixture agent", requested_at: new Date().toISOString(), expires_at: new Date(Date.now() + 30000).toISOString(),
      });
    }, { name, hash });
    const approval = page.getByRole("alertdialog");
    await expect(approval.getByRole("button", { name: /^Run once/ })).toBeVisible();
    await page.keyboard.press("Control+Enter");
    await expect(approval).toBeHidden();
    expect(await page.evaluate(() => window.desktopTransport.calls.filter(({ command }) => command === "decide_approval")))
      .toEqual([{ command: "decide_approval", args: { id: "request-1", hash, approved: true } }]);
  } finally {
    release.resolve();
  }
  await expect(page.locator("html")).toHaveAttribute("lang", "fr");
  await verifyDesktop();
});

test("A desktop approval keeps focus on its enabled controls and Escape never runs a statement", async ({ page }) => {
  const verifyDesktop = await openDesktop(page, { environment: "production" });
  await page.keyboard.press("6");
  const editor = page.locator(".cm-content");
  await expect(editor).toBeFocused();
  await page.keyboard.press("ControlOrMeta+a");
  const sql = "UPDATE sample SET label = label WHERE 1 = 0";
  await page.keyboard.type(sql);
  await page.keyboard.press("ControlOrMeta+Enter");
  const dialog = page.getByRole("alertdialog", { name: "Change data on production?" });
  const challenge = dialog.getByRole("textbox");
  const run = dialog.getByRole("button", { name: /mssql-demo/ });
  await expect(challenge).toBeFocused();
  await expect(run).toBeDisabled();
  await page.keyboard.press("Tab");
  await expect(dialog.getByRole("button", { name: "Cancel" })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(dialog.getByRole("button", { name: "Close" })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(challenge).toBeFocused();
  await challenge.fill(name);
  await expect(run).toBeEnabled();
  await page.keyboard.press("Shift+Tab");
  await page.keyboard.press("Shift+Tab");
  await expect(run).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
  await expect(editor).toBeFocused();
  const calls = await page.evaluate(() => window.desktopTransport.calls);
  expect(calls.find(({ command }) => command === "prepare_run_approval")?.args).toEqual({ target: { name, preference_scope: connection.preference_scope }, statements: [sql] });
  expect(calls.some(({ command }) => command === "run_sql")).toBe(false);
  await verifyDesktop();
});
