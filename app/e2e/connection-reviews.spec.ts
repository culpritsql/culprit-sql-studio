import { expect, test, type Page } from "@playwright/test";
import { join } from "node:path";
import english from "../../locales/en.json" with { type: "json" };
import type { ImportSelection } from "../src/gen/ImportSelection";
import type { ImportCandidate } from "../src/gen/ImportCandidate";
import type { DiscoveredDatabase } from "../src/gen/DiscoveredDatabase";
import type { ConnectionReview } from "../src/gen/ConnectionReview";

const apiPath = "/src/lib/api.ts";
const shots = process.env.CULPRIT_TLS_REWORK_SHOTS;

type ImportCapture = { rows: ImportCandidate[]; saves: ImportSelection[][]; refreshAttempts: number };
type DiscoveryCapture = { rows: DiscoveredDatabase[]; saves: ImportSelection[][] };

async function inspectImport(page: Page, failRefresh = false) {
  await page.goto("/");
  await page.evaluate(async ({ apiPath, failRefresh }) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const connectionsPath = "/src/lib/api/connections.ts";
    const { desktopConnections } = await import(connectionsPath) as typeof import("../src/lib/api/connections");
    const client = await api();
    const scan = client.importCandidates;
    const save = client.importConnections;
    const capture: ImportCapture = { rows: [], saves: [], refreshAttempts: 0 };
    const showcase = ["shop-prod", "events", "reports", "shop-staging", "billing"];
    const desktop = desktopConnections(async <T>(command: string, args?: Record<string, unknown>) => {
      if (command !== "import_connections") throw new Error(`Unexpected import command ${command}`);
      const selection = args!.items as ImportSelection[];
      capture.saves.push(structuredClone(selection));
      const saved = await save(selection);
      if (failRefresh) {
        const refresh = Promise.withResolvers<never>();
        Object.assign(window, { refuseRefresh: () => refresh.reject(new Error("Could not refresh the connection list")) });
        client.connections = () => {
          capture.refreshAttempts++;
          return refresh.promise;
        };
      }
      return saved.map((row) => row.name === "reviewed-billing" ? { ...row, save_warning: "standalone_reports_not_moved" } : row) as T;
    });
    client.importCandidates = async (source) => {
      const rows = await scan(source);
      capture.rows = showcase.map((alias) => rows.find((row) => row.alias === alias)!);
      return capture.rows;
    };
    client.importConnections = desktop.importConnections;
    Object.assign(window, { importCapture: capture });
  }, { apiPath, failRefresh });
  await page.getByRole("button", { name: "Import", exact: true }).click();
}

const imports = (page: Page) => page.evaluate(() => (window as unknown as { importCapture: ImportCapture }).importCapture);

test("import shows carried, default, omitted-option and weaker reviews and sends only the selected IDs", async ({ page }) => {
  await inspectImport(page);
  const panel = page.locator(".conn-panel");
  const reviews = panel.locator(".connection-review");
  await expect(reviews).toHaveCount(5);
  await expect(reviews.nth(0)).toContainText("Require encryption");
  await expect(reviews.nth(1)).toContainText(english["ui.connection_security.import_default"].replace("{mode}", "Verify certificate and hostname"));
  await expect(reviews.nth(1)).toContainText(english["ui.connection_security.source_tls_not_imported"]);
  await expect(reviews.nth(2)).not.toContainText(english["ui.connection_security.source_tls_not_imported"]);
  await expect(reviews.nth(3)).toContainText(english["ui.connection_security.source_tls_not_imported"]);
  await expect(reviews.nth(4)).toContainText("Trust server certificate");
  await expect(reviews.nth(4).getByText("Yes", { exact: true })).toBeVisible();
  await expect(reviews.nth(4).locator(".tag.medium")).toHaveText(english["ui.connection_security.weaker_than_default"]);
  await expect(panel.getByRole("checkbox")).toHaveCount(5);
  await expect(panel.getByRole("checkbox", { name: "Select billing" })).toBeEnabled();
  await expect(panel.getByText(english["ui.import_panel.tls_policy"], { exact: true })).toHaveCount(1);
  if (shots) await panel.screenshot({ path: join(shots, "import.png"), animations: "disabled" });

  const published = (await imports(page)).rows;
  await panel.getByRole("group").filter({ has: page.getByRole("checkbox", { name: "Select billing" }) }).getByRole("textbox", { name: "Connection name" }).fill("reviewed-billing");
  await panel.getByRole("button", { name: "Import 4 connections", exact: true }).click();
  await expect.poll(async () => (await imports(page)).saves).toEqual([published.slice(1).map((row, i) => ({
    candidate_id: row.candidate_id, alias: i === 3 ? "reviewed-billing" : row.alias, environment: row.environment,
  }))]);
  const card = page.locator(".conn-card").filter({ hasText: "reviewed-billing" });
  await expect(card).toBeVisible();
  await expect(page.getByRole("status")).toContainText(english["ui.connection_card.standalone_reports_not_moved"]);
  await expect(panel).toBeHidden();
});

test("a replaced import ID shows the backend refusal and rescanning loads a new preview", async ({ page }) => {
  await inspectImport(page);
  const panel = page.locator(".conn-panel");
  const submit = panel.getByRole("button", { name: "Import 4 connections", exact: true });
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

async function openAwsDiscovery(page: Page, term: string) {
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
      capture.rows = result.items.map((row) => ({ ...row, location: "Source location" }));
      return { ...result, items: capture.rows };
    };
    client.addDiscovered = desktopDiscovery(async <T>(command: string, args?: Record<string, unknown>) => {
      if (command !== "add_discovered") throw new Error(`Unexpected discovery command ${command}`);
      const selection = args!.items as ImportSelection[];
      capture.saves.push(structuredClone(selection));
      return (await save(selection)).map((row) => ({ ...row, save_warning: "standalone_reports_not_moved" })) as T;
    }).addDiscovered;
    Object.assign(window, { discoveryCapture: capture });
  }, apiPath);
  await page.getByRole("button", { name: "From AWS", exact: true }).click();
  await page.getByRole("textbox", { name: "Search databases" }).fill(term);
  await page.getByRole("button", { name: "Search", exact: true }).click();
  return page.locator(".conn-panel");
}

test("AWS discovery shows bundled additive roots and sends the reviewed selection by ID", async ({ page }) => {
  const panel = await openAwsDiscovery(page, "inventory");
  const review = panel.locator(".connection-review");
  await expect(review).toHaveCount(1);
  await expect(review).toContainText(english["ui.connection_security.import_default"].replace("{mode}", "Require encryption"));
  await expect(review).toContainText(english["ui.discover_panel.aws.ca_certificate"]);
  await expect(review).toContainText(english["ui.connection_security.ca_extends_default_roots"]);
  const identity = panel.locator(".where");
  await expect(identity).toContainText("us-east-1 · reader · password");
  await expect(identity).not.toContainText("Source location");
  expect(await panel.evaluate((element) => element.clientWidth)).toBe(880);
  await expect.poll(() => identity.evaluate((element) => ({
    horizontal: element.scrollWidth > element.clientWidth,
    vertical: element.scrollHeight > element.clientHeight,
  }))).toEqual({ horizontal: false, vertical: false });
  await expect(panel.getByText(english["ui.discover_panel.tls_policy"], { exact: true })).toHaveCount(1);
  if (shots) await panel.screenshot({ path: join(shots, "discovery.png"), animations: "disabled" });
  await panel.getByRole("button", { name: "Add 1 connection", exact: true }).click();
  const result = await page.evaluate(() => (window as unknown as { discoveryCapture: DiscoveryCapture }).discoveryCapture);
  const row = result.rows[0]!;
  expect(result.saves).toEqual([[{ candidate_id: row.candidate_id, alias: row.alias, environment: row.environment }]]);
  await expect(page.locator(".conn-card").filter({ hasText: row.alias })).toBeVisible();
  await expect(page.getByRole("status").filter({ hasText: row.alias })).toContainText(english["ui.connection_card.standalone_reports_not_moved"]);
  const mode = await page.evaluate(async ({ apiPath, alias }) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    return (await (await api()).connections()).find((row) => row.name === alias)?.security?.settings.mode;
  }, { apiPath, alias: row.alias });
  expect(mode).toBe(row.review!.tls_mode.kind === "default" ? row.review!.tls_mode.id : undefined);
});

test("Azure discovery renders reviewed Entra sign-in and a cloud default", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "From Azure", exact: true }).click();
  const panel = page.locator(".conn-panel");
  await panel.getByRole("textbox", { name: "Search databases" }).fill("catalog");
  await panel.getByRole("button", { name: "Search", exact: true }).click();
  await expect(panel.locator(".where")).toContainText("Microsoft Entra ID");
  await expect(panel.locator(".connection-review")).toContainText(english["ui.connection_security.import_default"].replace("{mode}", "Verify certificate and hostname"));
});

test("all prepared review facts render without falling back to the source TLS or identity", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async (apiPath) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const client = await api();
    const scan = client.importCandidates;
    client.importCandidates = async (source) => {
      const fixture = (await scan(source)).find((candidate) => candidate.alias === "shop-localhost")!;
      const review: ConnectionReview = {
        ...fixture.review!, host: "::1", port: null, default_port: 5432, database: "accounts", user: "reviewed_reader", auth: "password",
      };
      const noTls = {
        engine: "sqlite", host: "/tmp/orders.sqlite", port: null, database: null, default_port: undefined, user: null,
        auth: "none", tls_mode: { kind: "not_applicable" },
      } as const;
      const states: [string, Partial<ConnectionReview> | null][] = [
        ["local-default", {}],
        ["local-with-omission", { source_tls_not_imported: true }],
        ["reviewed-entra", { host: "catalog.example.test", auth: "entra", tls_mode: { kind: "explicit", id: "verify-full", label_key: "ui.connection_security.mode.verify_identity" } }],
        ["no-tls", noTls],
        ["no-tls-omission", { ...noTls, source_tls_not_imported: true }],
        ["intent-without-tls", { ...noTls, application_intent: "ReadOnly" }],
        ["path-with-additive", { engine: "mssql", tls_mode: { kind: "explicit", id: "true", label_key: "ui.connection_security.mode.required" }, ca_certificate: "/tmp/review-ca.pem", ca_extends_default_roots: true, certificate_hostname: "cert.example.test", application_intent: "ReadOnly", trust_server_certificate: false }],
        ["bundle-only", { bundled_rds_ca: true }],
        ["unavailable", null],
      ];
      return states.map(([alias, patch]) => ({
        ...fixture, alias, host: "source.example.test", user: "source_reader", auth: "password", saved_as: null,
        candidate_id: patch ? alias : undefined, review: patch ? { ...review, ...patch } : undefined,
      }));
    };
  }, apiPath);
  await page.getByRole("button", { name: "Import", exact: true }).click();
  const panel = page.locator(".conn-panel");
  const row = (name: string) => panel.getByRole("group").filter({ has: page.getByRole("checkbox", { name: `Select ${name}`, exact: true }) });
  const defaultLine = english["ui.connection_security.import_default"].replace("{mode}", "Prefer encryption");
  const note = english["ui.connection_security.source_tls_not_imported"];
  await expect(row("local-default").getByText(defaultLine, { exact: true })).toHaveCount(1);
  await expect(row("local-default").getByText(note, { exact: true })).toHaveCount(0);
  await expect(row("local-with-omission").getByText(defaultLine, { exact: true })).toHaveCount(1);
  await expect(row("local-with-omission").getByText(note, { exact: true })).toHaveCount(1);
  const identity = row("local-default").locator(".where");
  await expect(identity).toContainText("[::1]:5432/accounts · reviewed_reader · password");
  await expect(identity).not.toContainText(/source\.example\.test|source_reader/);
  await expect(row("reviewed-entra").locator(".where")).toContainText("catalog.example.test:5432/accounts · reviewed_reader · Microsoft Entra ID");
  await expect(row("local-default").getByRole("checkbox")).toHaveAccessibleDescription(`TLS mode ${defaultLine}`);
  await expect(row("local-default").getByRole("textbox", { name: "Connection name", exact: true })).toHaveValue("local-default");
  await expect(row("no-tls").getByRole("checkbox")).toBeEnabled();
  await expect(row("no-tls").locator(".connection-review")).toHaveCount(0);
  await expect(row("no-tls-omission").getByText(note, { exact: true })).toHaveCount(1);
  await expect(row("no-tls-omission").getByText("TLS mode", { exact: true })).toHaveCount(0);
  await expect(row("intent-without-tls").getByText("ReadOnly", { exact: true })).toBeVisible();
  await expect(row("intent-without-tls").getByText("TLS mode", { exact: true })).toHaveCount(0);
  const unavailable = row("unavailable");
  const explanation = english["ui.discover_panel.review_unavailable"];
  await expect(unavailable.getByRole("checkbox")).toBeDisabled();
  await expect(unavailable.getByRole("checkbox")).toHaveAccessibleDescription(explanation);
  await expect(unavailable.locator(".connection-review")).toHaveText(explanation);
  if (shots) await unavailable.screenshot({ path: join(shots, "row-unavailable.png"), animations: "disabled" });
  const path = row("path-with-additive");
  await expect(path.getByText("/tmp/review-ca.pem", { exact: true })).toBeVisible();
  await expect(path.getByText(english["ui.connection_security.ca_extends_default_roots"], { exact: true })).toBeVisible();
  await expect(path.getByText("cert.example.test", { exact: true })).toBeVisible();
  await expect(path.getByText("ReadOnly", { exact: true })).toBeVisible();
  await expect(path.getByText("No", { exact: true })).toBeVisible();
  await expect(row("bundle-only").getByText(english["ui.discover_panel.aws.ca_certificate"], { exact: true })).toBeVisible();
  await expect(row("bundle-only").getByText(english["ui.connection_security.ca_extends_default_roots"], { exact: true })).toHaveCount(0);
  await expect(row("bundle-only").getByText(english["ui.connection_security.trust"], { exact: true })).toHaveCount(0);
});

test("a committed warning survives a failed refresh and an active connection filter", async ({ page }) => {
  await inspectImport(page, true);
  const panel = page.locator(".conn-panel");
  await page.getByRole("textbox", { name: english["ui.connections.filter"], exact: true }).fill("pg-demo");
  await panel.getByRole("group").filter({ has: page.getByRole("checkbox", { name: "Select billing" }) }).getByRole("textbox", { name: "Connection name" }).fill("reviewed-billing");
  await panel.getByRole("button", { name: "Import 4 connections", exact: true }).click();
  const warning = page.getByRole("status").filter({ hasText: "reviewed-billing" });
  await expect(warning).toContainText(english["ui.connection_card.standalone_reports_not_moved"]);
  await expect.poll(async () => (await imports(page)).refreshAttempts).toBe(1);
  await expect(panel).toBeHidden();
  await page.evaluate(() => (window as unknown as { refuseRefresh: () => void }).refuseRefresh());
  await expect(page.getByText("Could not refresh the connection list", { exact: true })).toBeVisible();
  await expect(warning).toBeVisible();
  await expect(page.getByRole("button", { name: "Try again" })).toHaveCount(0);
  await expect(page.locator(".conn-card").filter({ hasText: "reviewed-billing" })).toHaveCount(0);
  if (shots) await warning.screenshot({ path: join(shots, "saved-with-warning.png"), animations: "disabled" });
  await page.getByRole("textbox", { name: english["ui.connections.filter"], exact: true }).clear();
  await expect(page.locator(".conn-card").filter({ hasText: "reviewed-billing" })).toBeVisible();
});

test("a committed warning stays with the saved target when a refresh reuses its alias", async ({ page }) => {
  await inspectImport(page);
  const panel = page.locator(".conn-panel");
  await panel.getByRole("group").filter({ has: page.getByRole("checkbox", { name: "Select billing" }) }).getByRole("textbox", { name: "Connection name" }).fill("reviewed-billing");
  await panel.getByRole("button", { name: "Import 4 connections", exact: true }).click();
  const warning = page.getByRole("status").filter({ hasText: "reviewed-billing" });
  await expect(warning).toContainText(english["ui.connection_card.standalone_reports_not_moved"]);
  async function refresh(host?: string) {
    await page.evaluate(async ({ apiPath, host }) => {
      const { api } = await import(apiPath) as typeof import("../src/lib/api");
      const storePath = "/src/lib/store.ts";
      const { loadConnections } = await import(storePath) as typeof import("../src/lib/store");
      const client = await api();
      const listed = await client.connections();
      client.connections = async () => listed.map((row) => row.name === "reviewed-billing" ? {
        ...row, host: host ?? row.host, environment: "staging", save_warning: undefined,
      } : row);
      await loadConnections();
    }, { apiPath, host });
  }
  await refresh();
  await expect(warning).toBeVisible();
  await refresh("replacement.example.test");
  await expect(page.locator(".conn-card").filter({ hasText: "reviewed-billing" })).toContainText("replacement.example.test");
  await expect(warning).toHaveCount(0);
});

test("both lists keep the endpoint and review readable at narrow widths", async ({ page }) => {
  await page.setViewportSize({ width: 680, height: 1100 });
  await inspectImport(page);
  const importList = page.locator(".conn-panel");
  await expect(importList.getByRole("checkbox", { name: "Select billing" })).toBeVisible();
  await expect(importList.locator(".where").first()).toHaveCSS("white-space", "normal");
  if (shots) await importList.screenshot({ path: join(shots, "import-narrow.png"), animations: "disabled" });
  const discovery = await openAwsDiscovery(page, "inventory");
  await expect(discovery.getByRole("checkbox", { name: "Select inventory-rds" })).toBeVisible();
  await expect(discovery.locator(".where")).toHaveCSS("white-space", "normal");
  if (shots) await discovery.screenshot({ path: join(shots, "discovery-narrow.png"), animations: "disabled" });
});
