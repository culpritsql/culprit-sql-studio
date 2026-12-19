import { expect, test, type Page } from "@playwright/test";
import english from "../../locales/en.json" with { type: "json" };
import { cardAction } from "./demo";
import type { ApprovalRequest } from "../src/gen/ApprovalRequest";
import type { ServerInfo } from "../src/gen/ServerInfo";
import { unknownEngine } from "../src/test/seventh-engine";

const apiPath = "/src/lib/api.ts";
const storePath = "/src/lib/store.ts";
const refusal = `This build of Culprit has no ${unknownEngine} support`;
type Probe = { parseRefused: boolean; tests: number; saves: number; aborted: boolean; release: (() => void) | null; releaseParse: (() => void) | null };
type ProbeWindow = typeof window & { admissionProbe: Probe };

async function installConnectionProbe(page: Page, held: boolean) {
  await page.goto("/");
  await page.evaluate(async ({ apiPath, held, engine }) => {
    const client = await (await import(apiPath) as typeof import("../src/lib/api")).api();
    const [saved] = (await client.connections()).filter((row) => row.name === "pg-demo");
    const server = (await client.latestReport(saved!, 10080, null))!.snapshot.server;
    const probe: Probe = { parseRefused: false, tests: 0, saves: 0, aborted: false, release: null, releaseParse: null };
    (window as ProbeWindow).admissionProbe = probe;
    client.parseConnection = async () => {
      const refused = probe.parseRefused;
      if (refused) await new Promise<void>((release) => { probe.releaseParse = release; });
      return {
        engine: refused ? engine : saved!.engine, host: "db.example.test", port: 5432, database: "orders",
        user: "reader", auth: "password", has_password: true, display: "orders", suggested_name: "test-orders",
        environment: "development", security: saved!.security,
      };
    };
    const check = async (signal?: AbortSignal): Promise<ServerInfo> => {
      probe.tests++;
      if (held) {
        signal?.addEventListener("abort", () => { probe.aborted = true; }, { once: true });
        await new Promise<void>((release) => { probe.release = release; });
        return server;
      }
      return { ...server, engine };
    };
    client.testConnection = async (_candidate, signal) => check(signal);
    client.testConnectionSettings = async (_target, _settings, signal) => check(signal);
    client.testSsh = async (_target, _settings, signal) => check(signal);
    client.addConnection = async () => { probe.saves++; return saved!; };
    client.setConnectionSettings = async () => { probe.saves++; return saved!; };
    client.setSsh = async () => { probe.saves++; return saved!; };
  }, { apiPath, held, engine: unknownEngine });
}

async function startNewConnection(page: Page) {
  await page.getByRole("button", { name: "New connection", exact: true }).click();
  await page.getByLabel("Connection string", { exact: true }).fill("postgres://reader:password@db.example.test/orders");
  await expect(page.getByRole("button", { name: "Test", exact: true })).toBeEnabled();
}

const probeCounts = (page: Page) => page.evaluate(() => {
  const { tests, saves, aborted } = (window as ProbeWindow).admissionProbe;
  return { tests, saves, aborted };
});

async function holdConnect(page: Page) {
  await installConnectionProbe(page, true);
  await startNewConnection(page);
  await page.getByRole("button", { name: "Connect and scan", exact: true }).click();
  await expect.poll(() => page.evaluate(() => !!(window as ProbeWindow).admissionProbe.release)).toBe(true);
  expect(await probeCounts(page)).toEqual({ tests: 1, saves: 0, aborted: false });
}

test("renaming a connection cancels the pending Connect probe before its late success can save", async ({ page }) => {
  await holdConnect(page);
  const name = page.locator(".new-conn").getByRole("textbox", { name: "Name", exact: true });
  await name.fill("renamed-orders");
  await expect.poll(() => probeCounts(page)).toEqual({ tests: 1, saves: 0, aborted: true });
  await page.evaluate(() => (window as ProbeWindow).admissionProbe.release?.());
  await expect(name).toHaveValue("renamed-orders");
  await expect(page.getByRole("button", { name: "Connect and scan", exact: true })).toBeEnabled();
  expect(await probeCounts(page)).toEqual({ tests: 1, saves: 0, aborted: true });
});

test("replacing the connection string aborts Connect before the new parse can refuse the engine", async ({ page }) => {
  await holdConnect(page);
  await page.evaluate(() => { (window as ProbeWindow).admissionProbe.parseRefused = true; });
  await page.getByLabel("Connection string", { exact: true }).fill("postgres://reader:password@db.example.test/other");
  await expect.poll(() => page.evaluate(() => !!(window as ProbeWindow).admissionProbe.releaseParse)).toBe(true);
  await expect(page.getByRole("button", { name: "Connect and scan", exact: true })).toHaveCount(0);
  expect(await probeCounts(page)).toEqual({ tests: 1, saves: 0, aborted: true });
  await page.evaluate(() => (window as ProbeWindow).admissionProbe.releaseParse?.());
  await expect(page.locator(".new-conn")).toContainText(refusal);
  await expect(page.getByRole("button", { name: "Connect and scan", exact: true })).toHaveCount(0);
  expect(await probeCounts(page)).toEqual({ tests: 1, saves: 0, aborted: true });
  await page.evaluate(() => (window as ProbeWindow).admissionProbe.release?.());
  await expect(page.locator(".new-conn")).toContainText(refusal);
  expect(await probeCounts(page)).toEqual({ tests: 1, saves: 0, aborted: true });
});

test("a probe with an unknown engine cannot show new-connection success or authorize Connect", async ({ page }) => {
  await installConnectionProbe(page, false);
  await startNewConnection(page);
  await page.getByRole("button", { name: "Test", exact: true }).click();
  await expect(page.locator(".new-conn")).toContainText(refusal);
  await expect(page.locator(".new-conn .test-result-ok")).toHaveCount(0);
  await page.getByRole("button", { name: "Connect and scan", exact: true }).click();
  await expect(page.locator(".new-conn")).toContainText(refusal);
  expect(await probeCounts(page)).toEqual({ tests: 2, saves: 0, aborted: false });
});

for (const [action, title, save] of [
  ["Edit connection", "Edit connection", "Save changes"],
  ["SSH jump host", "SSH jump host", "Save settings"],
] as const) {
  test(`an unknown probe result refuses ${title} Test and prevents Save`, async ({ page }) => {
    await installConnectionProbe(page, false);
    await cardAction(page, "pg-demo", new RegExp(`^${action}`));
    const dialog = page.getByRole("dialog", { name: title, exact: true });
    await dialog.getByRole("button", { name: "Test connection", exact: true }).click();
    await expect(dialog.getByRole("alert")).toHaveText(refusal);
    await expect(dialog.getByRole("button", { name: save, exact: true })).toBeDisabled();
    expect(await probeCounts(page)).toEqual({ tests: 1, saves: 0, aborted: false });
  });
}

test("a replacement under the same alias closes password and removal prompts", async ({ page }) => {
  await page.goto("/");
  const card = page.locator(".conn-card").filter({ hasText: "pg-demo" });
  await expect(card).toHaveCount(1);
  const refresh = (replace: boolean) => page.evaluate(async ({ path, replace }) => {
    const { getState, setState } = await import(path) as typeof import("../src/lib/store");
    setState({ connections: getState().connections.map((row) => row.name === "pg-demo" ? {
      ...row, has_secret: false, preference_scope: replace ? crypto.randomUUID() : row.preference_scope,
    } : row) });
  }, { path: storePath, replace });
  await refresh(false);
  await cardAction(page, "pg-demo", "Set password");
  const input = card.locator('input[type="password"]');
  await input.fill("draft");
  await refresh(true);
  await expect(input).toHaveCount(0);
  await cardAction(page, "pg-demo", "Remove");
  const confirm = card.getByRole("button", { name: "Remove", exact: true });
  await expect(confirm).toBeVisible();
  await refresh(true);
  await expect(confirm).toHaveCount(0);
  await expect(card).toHaveCount(1);
});

test("the demo rejects stale mutation targets after an SSH retarget", async ({ page }) => {
  await page.goto("/");
  const result = await page.evaluate(async (path) => {
    const client = await (await import(path) as typeof import("../src/lib/api")).api();
    const before = (await client.connections()).find((row) => row.name === "pg-demo")!;
    const after = await client.setSsh(before, { destination: "other-jump", port: null, identity_file: null });
    const attempts = await Promise.allSettled([
      client.validatePasswordTarget(before), client.setPassword(before, "draft"),
      client.setConnectionSettings(before, { environment: "production" }),
      client.setAgentAccess(before, "off"), client.setQueryLog(before, null),
      client.setSsh(before, null), client.renameConnection(before, "orders"), client.removeConnection(before),
    ]);
    const current = (await client.connections()).find((row) => row.name === before.name);
    return {
      changed: before.preference_scope !== after.preference_scope,
      rejected: attempts.every((attempt) => attempt.status === "rejected" && attempt.reason.detail?.["collection-stopped"] === "source-changed"),
      unchanged: current === after,
    };
  }, apiPath);
  expect(result).toEqual({ changed: true, rejected: true, unchanged: true });
});

for (const change of ["policy", "route"] as const) {
  test(`replacing a saved ${change} under the same alias retires its draft and pending Test`, async ({ page }) => {
    await installConnectionProbe(page, true);
    await cardAction(page, "pg-demo", "Edit connection");
    const dialog = page.getByRole("dialog", { name: "Edit connection", exact: true });
    await dialog.getByRole("radio", { name: english["ui.environments.staging"], exact: true }).click();
    await expect(dialog.getByText("Unsaved changes")).toBeVisible();
    await dialog.getByRole("button", { name: "Test connection", exact: true }).click();
    await expect.poll(async () => (await probeCounts(page)).tests).toBe(1);
    await page.evaluate(async ({ storePath, change }) => {
      const { getState, setState } = await import(storePath) as typeof import("../src/lib/store");
      const connections = getState().connections;
      const original = connections.find(({ name }) => name === "pg-demo")!;
      const file = connections.find(({ name }) => name === "sqlite-demo")!;
      const replacement = change === "route" ? { ...file, name: original.name } : {
        ...original, security: { ...original.security!, requires_verified_tls: true },
      };
      setState({ connections: connections.map((row) => row === original ? replacement : row) });
    }, { storePath, change });
    await expect(dialog.getByText("Unsaved changes")).toHaveCount(0);
    if (change === "route") await expect(dialog.getByLabel("TLS mode", { exact: true })).toHaveCount(0);
    await expect.poll(async () => (await probeCounts(page)).aborted).toBe(true);
    await page.evaluate(() => (window as ProbeWindow).admissionProbe.release?.());
    await expect(dialog.getByText(/Connection succeeded/)).toHaveCount(0);
    expect(await probeCounts(page)).toEqual({ tests: 1, saves: 0, aborted: true });
  });
}

test("a refreshed agent target with no facts has neither a Run button nor a working shortcut; denial stays available", async ({ page }) => {
  await page.clock.install();
  await page.goto("/");
  await expect(page.locator(".conn-card").filter({ hasText: "pg-demo" })).toBeVisible();
  await page.evaluate(async (apiPath) => {
    const client = await (await import(apiPath) as typeof import("../src/lib/api")).api();
    const request: ApprovalRequest = {
      id: "request-1", connection: "pg-demo", environment: "development", tool: "run", sql: "select 1",
      hash: "a".repeat(64), client: "Fixture agent", requested_at: new Date().toISOString(),
      expires_at: new Date(Date.now() + 30000).toISOString(),
    };
    const decisions: boolean[] = [];
    Object.assign(window, { admissionApproval: { request, decisions } });
    client.pendingApprovals = async () => [request];
    client.decideApproval = async (_id, _hash, approved) => { decisions.push(approved); };
  }, apiPath);
  await page.clock.runFor(1200);
  const dialog = page.getByRole("alertdialog");
  await expect(dialog.getByRole("button", { name: /^Run once/ })).toBeVisible();
  await page.evaluate(async ({ storePath, engine }) => {
    const { getState, setState } = await import(storePath) as typeof import("../src/lib/store");
    setState({ connections: getState().connections.map((row) => row.name === "pg-demo" ? { ...row, engine } : row) });
  }, { storePath, engine: unknownEngine });
  await expect(dialog.getByRole("alert")).toHaveText(refusal);
  await expect(dialog.getByRole("button", { name: /^Run once/ })).toHaveCount(0);
  await page.keyboard.press("Control+Enter");
  await page.keyboard.press("Meta+Enter");
  // The ✕ denies too, under the same name; this is the footer's Deny.
  await dialog.locator(".ui-dialog-foot").getByRole("button", { name: /^Deny/ }).click();
  await expect(dialog).toHaveCount(0);
  const decisions = () => page.evaluate(() => (window as unknown as { admissionApproval: { decisions: boolean[] } }).admissionApproval.decisions);
  expect(await decisions()).toEqual([false]);

  await page.evaluate(() => {
    const { request } = (window as unknown as { admissionApproval: { request: ApprovalRequest } }).admissionApproval;
    request.id = "request-2";
    request.requested_at = new Date().toISOString();
    request.expires_at = new Date(Date.now() + 5000).toISOString();
  });
  await page.clock.runFor(1200);
  await expect(dialog.getByRole("alert")).toHaveText(refusal);
  await expect(dialog.getByRole("button", { name: /^Run once/ })).toHaveCount(0);
  await page.clock.runFor(5000);
  await expect(dialog).toHaveCount(0);
  expect(await decisions()).toEqual([false, false]);
});
