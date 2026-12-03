import { expect, test, type Page } from "@playwright/test";
import { join } from "node:path";
import english from "../../locales/en.json" with { type: "json" };
import type { ImportSelection } from "../src/gen/ImportSelection";
import type { ImportCandidate } from "../src/gen/ImportCandidate";
import type { DiscoveredDatabase } from "../src/gen/DiscoveredDatabase";

const apiPath = "/src/lib/api.ts";
const shots = process.env.CULPRIT_TLS_REWORK_SHOTS;

type ImportCapture = { rows: ImportCandidate[]; saves: ImportSelection[][] };
type DiscoveryCapture = { rows: DiscoveredDatabase[]; saves: ImportSelection[][] };

async function inspectImport(page: Page) {
  await page.goto("/");
  await page.evaluate(async (apiPath) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const connectionsPath = "/src/lib/api/connections.ts";
    const { desktopConnections } = await import(connectionsPath) as typeof import("../src/lib/api/connections");
    const client = await api();
    const scan = client.importCandidates;
    const save = client.importConnections;
    const capture: ImportCapture = { rows: [], saves: [] };
    const showcase = ["shop-prod", "events", "shop-staging", "billing"];
    const desktop = desktopConnections(async <T>(command: string, args?: Record<string, unknown>) => {
      if (command !== "import_connections") throw new Error(`Unexpected import command ${command}`);
      const selection = args!.items as ImportSelection[];
      capture.saves.push(structuredClone(selection));
      const saved = await save(selection);
      return saved.map((row) => ({ ...row, save_warning: "legacy_reports_not_moved" })) as T;
    });
    client.importCandidates = async (source) => {
      const rows = await scan(source);
      capture.rows = showcase.map((alias) => rows.find((row) => row.alias === alias)!);
      return capture.rows;
    };
    client.importConnections = desktop.importConnections;
    Object.assign(window, { importCapture: capture });
  }, apiPath);
  await page.getByRole("button", { name: "Import", exact: true }).click();
}

const imports = (page: Page) => page.evaluate(() => (window as unknown as { importCapture: ImportCapture }).importCapture);

test("import shows carried, default, omitted-option and weaker reviews and sends only the selected IDs", async ({ page }) => {
  await inspectImport(page);
  const panel = page.locator(".conn-panel");
  const reviews = panel.locator(".connection-review");
  await expect(reviews).toHaveCount(4);
  await expect(reviews.nth(0)).toContainText("Require encryption");
  await expect(reviews.nth(1)).toContainText(english["ui.connection_security.import_default"].replace("{mode}", "Verify certificate and hostname"));
  await expect(reviews.nth(1)).not.toContainText(english["ui.connection_security.source_tls_not_imported"]);
  await expect(reviews.nth(2)).toContainText(english["ui.connection_security.source_tls_not_imported"]);
  await expect(reviews.nth(2)).not.toContainText("Culprit's default applies");
  await expect(reviews.nth(3)).toContainText("Trust server certificate");
  await expect(reviews.nth(3).locator(".tag.medium")).toHaveText(english["ui.connection_security.weaker_than_default"]);
  await expect(panel.getByRole("checkbox")).toHaveCount(4);
  await expect(panel.getByRole("checkbox").nth(3)).toBeEnabled();
  await expect(panel.getByText(english["ui.import_panel.tls_policy"], { exact: true })).toHaveCount(1);
  if (shots) await panel.screenshot({ path: join(shots, "import.png"), animations: "disabled" });

  const published = (await imports(page)).rows;
  await panel.locator(".alias-input").nth(3).fill("reviewed-billing");
  await panel.getByRole("button", { name: "Import 3 connections", exact: true }).click();
  await expect.poll(async () => (await imports(page)).saves).toEqual([published.slice(1).map((row, i) => ({
    candidate_id: row.candidate_id, alias: i === 2 ? "reviewed-billing" : row.alias, environment: row.environment,
  }))]);
  const card = page.locator(".conn-card").filter({ hasText: "reviewed-billing" });
  await expect(card.getByRole("status")).toHaveText(english["ui.connection_card.legacy_reports_not_moved"]);
  await expect(panel).toBeHidden();
});

test("a replaced import ID shows the backend refusal and rescanning loads a new preview", async ({ page }) => {
  await inspectImport(page);
  const panel = page.locator(".conn-panel");
  const submit = panel.getByRole("button", { name: "Import 3 connections", exact: true });
  await expect(submit).toBeEnabled();
  const first = (await imports(page)).rows[1]!.candidate_id;
  await page.evaluate(async (apiPath) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    await (await api()).importCandidates(null);
  }, apiPath);
  await submit.click();
  await expect(panel).toContainText(english["engine.import.preview_changed"]);
  expect((await imports(page)).saves[0]?.[0]?.candidate_id).toBe(first);
  await panel.getByRole("button", { name: "Try again", exact: true }).click();
  await expect(submit).toBeEnabled();
  expect((await imports(page)).rows[1]!.candidate_id).not.toBe(first);
});

test("AWS discovery shows bundled additive roots and sends the reviewed selection by ID", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async (apiPath) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const discoveryPath = "/src/lib/api/discovery.ts";
    const { desktopDiscovery } = await import(discoveryPath) as typeof import("../src/lib/api/discovery");
    const client = await api();
    const find = client.discoverAws;
    const save = client.addDiscovered;
    const capture: DiscoveryCapture = { rows: [], saves: [] };
    client.discoverAws = async (...args) => {
      const result = await find(...args);
      capture.rows = result.items;
      return result;
    };
    client.addDiscovered = desktopDiscovery(async <T>(command: string, args?: Record<string, unknown>) => {
      if (command !== "add_discovered") throw new Error(`Unexpected discovery command ${command}`);
      const selection = args!.items as ImportSelection[];
      capture.saves.push(structuredClone(selection));
      return await save(selection) as T;
    }).addDiscovered;
    Object.assign(window, { discoveryCapture: capture });
  }, apiPath);
  await page.getByRole("button", { name: "From AWS", exact: true }).click();
  await page.getByRole("textbox", { name: "Search databases" }).fill("inventory");
  await page.getByRole("button", { name: "Search", exact: true }).click();
  const panel = page.locator(".conn-panel");
  const review = panel.locator(".connection-review");
  await expect(review).toHaveCount(1);
  await expect(review).toContainText(english["ui.discover_panel.aws.ca_certificate"]);
  await expect(review).toContainText(english["ui.connection_security.ca_extends_default_roots"]);
  await expect(panel.getByText(english["ui.discover_panel.tls_policy"], { exact: true })).toHaveCount(1);
  if (shots) await panel.screenshot({ path: join(shots, "discovery.png"), animations: "disabled" });
  await panel.getByRole("button", { name: "Add 1 connection", exact: true }).click();
  const result = await page.evaluate(() => (window as unknown as { discoveryCapture: DiscoveryCapture }).discoveryCapture);
  const row = result.rows[0]!;
  expect(result.saves).toEqual([[{ candidate_id: row.candidate_id, alias: row.alias, environment: row.environment }]]);
  await expect(page.locator(".conn-card").filter({ hasText: row.alias })).toBeVisible();
});
