import { expect, test, type Page } from "@playwright/test";
import { join } from "node:path";
import type { ConnectionSettings } from "../src/gen/ConnectionSettings";
import type { ConnectionSecurity } from "../src/gen/ConnectionSecurity";
import type { NewConnection } from "../src/gen/NewConnection";
import type { ParsedConnection } from "../src/gen/ParsedConnection";

const apiPath = "/src/lib/api.ts";
const shots = process.env.CULPRIT_TLS_REWORK_SHOTS;
const certificate = "/tmp/orders-ca.pem";
const verified: ConnectionSecurity = {
  mode: "verify-full", ca_certificate: certificate, certificate_hostname: null, trust_server_certificate: false,
};
type Recorded = { edits: ConnectionSettings[]; tests: ConnectionSettings[]; newTests: NewConnection[] };
type Fixture = "normal" | "legacy" | "new";

async function install(page: Page, fixture: Fixture = "normal") {
  await page.goto("/");
  await page.evaluate(async ({ apiPath, fixture, verified }) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const connectionsPath = "/src/lib/api/connections.ts";
    const storePath = "/src/lib/store.ts";
    const { desktopConnections } = await import(connectionsPath) as typeof import("../src/lib/api/connections");
    const { getState, setState, loadConnections } = await import(storePath) as typeof import("../src/lib/store");
    const client = await api();
    const update = client.setConnectionSettings;
    const connections = client.connections;
    const sample = (await client.latestReport("pg-demo", 10080, null))!;
    const recorded: Recorded = { edits: [], tests: [], newTests: [] };
    const probe = {
      outcome: { kind: "connected", server: sample.snapshot.server },
      acquisition: { kind: "unavailable", reason: "Fixture probe" },
    };
    Object.assign(window, { settingsRecorded: recorded });
    const adapter = desktopConnections(async <T>(command: string, args?: Record<string, unknown>) => {
      switch (command) {
        case "begin_connection_test":
        case "cancel_connection_test":
          return undefined as T;
        case "test_connection_settings":
          recorded.tests.push(structuredClone(args!.settings as ConnectionSettings));
          return probe as T;
        case "test_connection":
          recorded.newTests.push(structuredClone(args!.input as NewConnection));
          return probe as T;
        case "set_connection_settings": {
          const settings = args!.settings as ConnectionSettings;
          recorded.edits.push(structuredClone(settings));
          return await update(args!.name as string, settings) as T;
        }
        default:
          throw new Error(`Unexpected connection command ${command}`);
      }
    });
    client.testConnectionSettings = adapter.testConnectionSettings;
    client.testConnection = adapter.testConnection;
    client.setConnectionSettings = adapter.setConnectionSettings;
    if (fixture === "normal") {
      const row = (await connections()).find((row) => row.name === "pg-demo")!;
      await update(row.name, { environment: row.environment, security: verified });
      await loadConnections();
    } else if (fixture === "legacy") {
      const loaded = await connections();
      setState({ connections: getState().connections.map((row) => row.name === "mssql-demo" ? {
        ...row,
        security: {
          settings: { ...verified, mode: "on", trust_server_certificate: true },
          default_mode: "true", effective_mode: "on", requires_verified_tls: false,
        },
      } : loaded.find((saved) => saved.name === row.name) ?? row) });
    } else {
      client.parseConnection = async (_input, engine): Promise<ParsedConnection> => ({
        engine, host: "orders.example.test", port: 5432, database: "orders", user: "reader", auth: "password",
        has_password: true, display: "orders", suggested_name: "orders",
        environment: "development", security: { settings: verified, default_mode: "verify-full", effective_mode: "verify-full", requires_verified_tls: false },
      });
    }
  }, { apiPath, fixture, verified });
}

const recorded = (page: Page) => page.evaluate(() => (window as unknown as { settingsRecorded: Recorded }).settingsRecorded);

async function settings(page: Page, name = "pg-demo") {
  await page.getByRole("button", { name: `Edit connection settings for ${name}`, exact: true }).click();
  return page.getByRole("dialog", { name: "Edit connection", exact: true });
}

test("an environment-only edit sends no TLS object and keeps the saved certificate policy", async ({ page }) => {
  await install(page);
  const dialog = await settings(page);
  await dialog.getByRole("radio", { name: "staging", exact: true }).click();
  await dialog.getByRole("button", { name: "Test connection", exact: true }).click();
  await expect.poll(async () => (await recorded(page)).tests).toEqual([{ environment: "staging" }]);
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect((await recorded(page)).edits).toEqual([{ environment: "staging" }]);
  await settings(page);
  await expect(dialog.getByLabel("TLS mode", { exact: true })).toHaveValue("verify-full");
  await dialog.getByText("Certificate options", { exact: true }).click();
  await expect(dialog.getByLabel("CA certificate", { exact: true })).toHaveValue(certificate);
});

test("changing TLS mode sends only usable settings and keeps the CA in the local draft", async ({ page }) => {
  await install(page);
  const dialog = await settings(page);
  const tls = dialog.locator(".connection-security");
  await dialog.getByText("Certificate options", { exact: true }).click();
  await expect(dialog.getByLabel("CA certificate", { exact: true })).toHaveValue(certificate);
  if (shots) await tls.screenshot({ path: join(shots, "settings-with-ca.png"), animations: "disabled" });

  const mode = dialog.getByLabel("TLS mode", { exact: true });
  await mode.selectOption("prefer");
  await expect(dialog.getByLabel("CA certificate", { exact: true })).toHaveCount(0);
  if (shots) await tls.screenshot({ path: join(shots, "settings-without-ca.png"), animations: "disabled" });
  await mode.selectOption("verify-full");
  await dialog.getByText("Certificate options", { exact: true }).click();
  await expect(dialog.getByLabel("CA certificate", { exact: true })).toHaveValue(certificate);
  await mode.selectOption("prefer");

  const expected = { security: { ...verified, mode: "prefer", ca_certificate: null } };
  await dialog.getByRole("button", { name: "Test connection", exact: true }).click();
  await expect.poll(async () => (await recorded(page)).tests).toEqual([expect.objectContaining(expected)]);
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect((await recorded(page)).edits).toEqual([expect.objectContaining(expected)]);
});

test("initial masking does not make an untouched legacy policy dirty", async ({ page }) => {
  await install(page, "legacy");
  const dialog = await settings(page, "mssql-demo");
  await expect(dialog.getByLabel("TLS mode", { exact: true })).toHaveValue("on");
  await expect(dialog.getByText("Unsaved changes")).toHaveCount(0);
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect((await recorded(page)).edits).toEqual([]);
});

test("the new connection form also omits a CA in a mode that cannot use one", async ({ page }) => {
  await install(page, "new");
  await page.getByRole("button", { name: "New connection", exact: true }).click();
  await page.getByRole("button", { name: "Database type", exact: true }).click();
  await page.getByRole("option").filter({ hasText: "PostgreSQL" }).click();
  await page.getByLabel("Connection string", { exact: true }).fill("postgres://reader:password@orders.example.test/orders");
  await page.getByLabel("TLS mode", { exact: true }).selectOption("prefer");
  await expect(page.getByLabel("CA certificate", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Test", exact: true }).click();
  await expect.poll(async () => (await recorded(page)).newTests.map((test) => test.security)).toEqual([
    { ...verified, mode: "prefer", ca_certificate: null },
  ]);
});
