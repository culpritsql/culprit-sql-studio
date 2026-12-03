import { expect, test, type Page } from "@playwright/test";
import { join } from "node:path";
import english from "../../locales/en.json" with { type: "json" };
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
type Recorded = { edits: ConnectionSettings[]; tests: ConnectionSettings[]; newTests: NewConnection[]; adds: NewConnection[] };
type Fixture = "normal" | "legacy" | "new";
type Refusal = { phase: "parse" | "test"; security: ConnectionSecurity; defaultMode: string; port: number; hint: string };

async function install(page: Page, fixture: Fixture = "normal", refusal?: Refusal) {
  await page.goto("/");
  await page.evaluate(async ({ apiPath, fixture, verified, refusal, message }) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const connectionsPath = "/src/lib/api/connections.ts";
    const storePath = "/src/lib/store.ts";
    const { desktopConnections } = await import(connectionsPath) as typeof import("../src/lib/api/connections");
    const { getState, setState, loadConnections } = await import(storePath) as typeof import("../src/lib/store");
    const client = await api();
    const update = client.setConnectionSettings;
    const connections = client.connections;
    const sample = (await client.latestReport("pg-demo", 10080, null))!;
    const recorded: Recorded = { edits: [], tests: [], newTests: [], adds: [] };
    const probe = {
      outcome: { kind: "connected", server: sample.snapshot.server },
      acquisition: { kind: "unavailable", reason: "Fixture probe" },
    };
    const rawRefusal = { code: "invalid_input", message, hint: refusal?.hint ?? null };
    Object.assign(window, { settingsRecorded: recorded });
    const adapter = desktopConnections(async <T>(command: string, args?: Record<string, unknown>) => {
      switch (command) {
        case "begin_connection_test":
        case "cancel_connection_test":
          return undefined as T;
        case "test_connection_settings":
          recorded.tests.push(structuredClone(args!.settings as ConnectionSettings));
          return probe as T;
        case "parse_connection": {
          if (refusal?.phase === "parse") throw rawRefusal;
          const policy = refusal?.security ?? verified;
          const parsed: ParsedConnection = {
            engine: args!.engine as ParsedConnection["engine"], host: "orders.example.test", port: refusal?.port ?? 5432,
            database: "orders", user: "reader", auth: "password", has_password: true, display: "orders", suggested_name: "orders",
            environment: "development", security: { settings: policy, default_mode: refusal?.defaultMode ?? "verify-full", effective_mode: policy.mode!, requires_verified_tls: false },
          };
          return parsed as T;
        }
        case "test_connection":
          recorded.newTests.push(structuredClone(args!.input as NewConnection));
          if (refusal?.phase === "test") return { ...probe, outcome: { kind: "failed", error: rawRefusal } } as T;
          return probe as T;
        case "add_connection": {
          const input = args!.input as NewConnection;
          recorded.adds.push(structuredClone(input));
          return { name: input.name } as T;
        }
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
    client.addConnection = adapter.addConnection;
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
      client.parseConnection = adapter.parseConnection;
    }
  }, { apiPath, fixture, verified, refusal, message: english["core.connection_security.unsupported_certificate_options"] });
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

test("blank CA fields are sent as absent with the trust override", async ({ page }) => {
  await install(page);
  const dialog = await settings(page, "mssql-demo");
  const mode = dialog.getByLabel("TLS mode", { exact: true });
  await mode.selectOption((await mode.inputValue()) === "false" ? "true" : "false");
  await dialog.getByText("Certificate options", { exact: true }).click();
  await dialog.getByLabel("CA certificate", { exact: true }).fill("   ");
  await dialog.getByRole("checkbox", { name: "Trust server certificate", exact: true }).check();
  await dialog.getByRole("button", { name: "Test connection", exact: true }).click();
  const projected = { ca_certificate: null, trust_server_certificate: true };
  await expect.poll(async () => (await recorded(page)).tests[0]?.security).toMatchObject(projected);
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden();
  expect((await recorded(page)).edits[0]?.security).toMatchObject(projected);
});

async function pasteConnection(page: Page, provider: string, input: string) {
  await page.getByRole("button", { name: "New connection", exact: true }).click();
  await page.getByRole("button", { name: "Database type", exact: true }).click();
  await page.getByRole("option").filter({ hasText: provider }).click();
  await page.getByLabel("Connection string", { exact: true }).fill(input);
}

async function newNetworkConnection(page: Page, input = "postgres://reader:password@orders.example.test/orders") {
  await pasteConnection(page, "PostgreSQL", input);
  await expect(page.getByLabel("TLS mode", { exact: true })).toHaveValue("verify-full");
}

test("the new connection form also omits a CA in a mode that cannot use one", async ({ page }) => {
  await install(page, "new");
  await newNetworkConnection(page);
  await page.getByLabel("TLS mode", { exact: true }).selectOption("prefer");
  await expect(page.getByLabel("CA certificate", { exact: true })).toHaveCount(0);
  await page.getByRole("button", { name: "Test", exact: true }).click();
  await expect.poll(async () => (await recorded(page)).newTests.map((test) => test.security)).toEqual([
    { ...verified, mode: "prefer", ca_certificate: null },
  ]);
});

test("untouched new TLS stays in the parsed display and is omitted from Test, preflight and Add", async ({ page }) => {
  await install(page, "new");
  const input = "postgres://reader:password@orders.example.test/orders?sslmode=verify-full&sslrootcert=/tmp/orders-ca.pem";
  await newNetworkConnection(page, input);
  await page.getByText("Certificate options", { exact: true }).click();
  await expect(page.getByLabel("CA certificate", { exact: true })).toHaveValue(certificate);
  await page.getByRole("button", { name: "Test", exact: true }).click();
  await expect.poll(async () => (await recorded(page)).newTests.length).toBe(1);
  await page.getByRole("button", { name: "Connect and scan", exact: true }).click();
  await expect.poll(async () => (await recorded(page)).adds.length).toBe(1);
  const payloads = await recorded(page);
  expect(payloads.newTests).toHaveLength(2);
  for (const payload of [...payloads.newTests, ...payloads.adds]) {
    expect(payload.input).toBe(input);
    expect(payload).not.toHaveProperty("security");
  }
});

const rawRefusals = [
  {
    provider: "PostgreSQL", input: "postgres://reader:password@orders.example.test/orders?sslmode=prefer&sslrootcert=/tmp/orders-ca.pem",
    security: { ...verified, mode: "prefer" }, defaultMode: "verify-full", port: 5432,
    hint: "Remove the CA option or choose a TLS mode that uses it.",
  },
  {
    provider: "SQL Server", input: "mssql://reader:password@orders.example.test/orders?encrypt=strict&trustServerCertificate=true",
    security: { ...verified, mode: "strict", ca_certificate: null, trust_server_certificate: true }, defaultMode: "true", port: 1433,
    hint: "Remove the trust override from the connection string.",
  },
];

async function expectRawRefusal(page: Page, hint: string) {
  const form = page.locator(".new-conn");
  await expect(form.getByRole("alert")).toContainText(english["core.connection_security.unsupported_certificate_options"]);
  await expect(form.getByRole("alert")).toContainText(hint);
  await expect(form.locator(".connection-security")).toHaveCount(0);
  await expect(form.locator(".tag.good")).toHaveCount(0);
}

for (const example of rawRefusals) {
  test(`${example.provider} raw TLS refusal at Parse shows the message and hint without a policy`, async ({ page }) => {
    await install(page, "new", { ...example, phase: "parse" });
    await pasteConnection(page, example.provider, example.input);
    await expectRawRefusal(page, example.hint);
    await expect(page.getByRole("button", { name: "Test", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Connect and scan", exact: true })).toHaveCount(0);
    expect(await recorded(page)).toMatchObject({ newTests: [], adds: [] });
  });

  test(`${example.provider} raw TLS refusal at Test and Connect preflight hides the policy and prevents Add`, async ({ page }) => {
    await install(page, "new", { ...example, phase: "test" });
    await pasteConnection(page, example.provider, example.input);
    await expect(page.getByLabel("TLS mode", { exact: true })).toHaveValue(example.security.mode!);
    await page.getByRole("button", { name: "Test", exact: true }).click();
    await expectRawRefusal(page, example.hint);
    await page.getByRole("button", { name: "Connect and scan", exact: true }).click();
    await expect.poll(async () => (await recorded(page)).newTests.length).toBe(2);
    await expectRawRefusal(page, example.hint);
    const payloads = await recorded(page);
    for (const payload of payloads.newTests) {
      expect(payload.input).toBe(example.input);
      expect(payload).not.toHaveProperty("security");
    }
    expect(payloads.adds).toEqual([]);
    if (shots && example.security.mode === "strict") {
      await page.locator(".new-conn").screenshot({ path: join(shots, "new-connection-refused.png"), animations: "disabled" });
    }
  });
}
