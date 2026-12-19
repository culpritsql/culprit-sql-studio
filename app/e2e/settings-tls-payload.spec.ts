import { expect, test, type Locator, type Page } from "@playwright/test";
import { cardAction } from "./demo";
import { join } from "node:path";
import english from "../../locales/en.json" with { type: "json" };
import type { ConnectionSettings } from "../src/gen/ConnectionSettings";
import type { ConnectionSecurity } from "../src/gen/ConnectionSecurity";
import type { NewConnection } from "../src/gen/NewConnection";
import type { ParsedConnection } from "../src/gen/ParsedConnection";
import type { SavedConnectionTarget } from "../src/lib/saved-target";
import { formatMessage } from "../src/lib/message-format";

const apiPath = "/src/lib/api.ts";
const shots = process.env.CULPRIT_TLS_REWORK_SHOTS;
const certificate = "/tmp/orders-ca.pem";
const verified: ConnectionSecurity = {
  mode: "verify-full", ca_certificate: certificate, certificate_hostname: null, trust_server_certificate: false,
};
type Recorded = { edits: ConnectionSettings[]; tests: ConnectionSettings[]; newTests: NewConnection[]; adds: NewConnection[] };
type Fixture = "normal" | "legacy" | "new" | "settings-refusal";
type Refusal = { phase: "parse" | "test"; security: ConnectionSecurity; defaultMode: string; port: number; hint: string | null };
const unsupportedCertificates = (hint: string | null) => ({
  code: "invalid_input", message: english["core.connection_security.unsupported_certificate_options"], hint,
});
const trustOption = { option: "trustServerCertificate" };
const caOption = { option: "sslrootcert" };
const caWithTrustHint = formatMessage(english["core.connection_security.ca_with_trust_override_hint"], trustOption, english._meta);

async function install(page: Page, fixture: Fixture = "normal", refusal?: Refusal) {
  await page.goto("/");
  await page.evaluate(async ({ apiPath, fixture, verified, refusal, rawRefusal, settingsRefusal }) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const connectionsPath = "/src/lib/api/connections.ts";
    const storePath = "/src/lib/store.ts";
    const { desktopConnections } = await import(connectionsPath) as typeof import("../src/lib/api/connections");
    const { getState, setState, loadConnections } = await import(storePath) as typeof import("../src/lib/store");
    const client = await api();
    const update = client.setConnectionSettings;
    const connections = client.connections;
    const saved = (await connections()).find((row) => row.name === "pg-demo")!;
    const sample = (await client.latestReport(saved, 10080, null))!;
    const recorded: Recorded = { edits: [], tests: [], newTests: [], adds: [] };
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
          if (fixture === "settings-refusal") return { ...probe, outcome: { kind: "failed", error: settingsRefusal } } as T;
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
          return await update(args!.target as SavedConnectionTarget, settings) as T;
        }
        default:
          throw new Error(`Unexpected connection command ${command}`);
      }
    });
    client.testConnectionSettings = adapter.testConnectionSettings;
    client.testConnection = adapter.testConnection;
    client.addConnection = adapter.addConnection;
    client.setConnectionSettings = adapter.setConnectionSettings;
    if (fixture === "normal" || fixture === "settings-refusal") {
      const row = (await connections()).find((row) => row.name === "pg-demo")!;
      await update(row, { environment: row.environment, security: verified });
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
  }, {
    apiPath, fixture, verified, refusal, rawRefusal: unsupportedCertificates(refusal?.hint ?? null),
    settingsRefusal: unsupportedCertificates(caWithTrustHint),
  });
}

const recorded = (page: Page) => page.evaluate(() => (window as unknown as { settingsRecorded: Recorded }).settingsRecorded);

async function settings(page: Page, name = "pg-demo") {
  await cardAction(page, name, "Edit connection");
  return page.getByRole("dialog", { name: "Edit connection", exact: true });
}

test("an environment-only edit sends no TLS object and keeps the saved certificate policy", async ({ page }) => {
  await install(page);
  const dialog = await settings(page);
  await dialog.getByRole("radio", { name: english["ui.environments.staging"], exact: true }).click();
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

test("saved settings Test and Save show the backend hint for a CA with the Mandatory trust override", async ({ page }) => {
  await page.setViewportSize({ width: 1400, height: 1100 });
  await install(page, "settings-refusal");
  const dialog = await settings(page, "mssql-demo");
  await dialog.getByLabel("TLS mode", { exact: true }).selectOption("true");
  await dialog.getByText("Certificate options", { exact: true }).click();
  await dialog.getByLabel("CA certificate", { exact: true }).fill(certificate);
  await dialog.getByRole("checkbox", { name: "Trust server certificate", exact: true }).check();
  const alert = dialog.getByRole("alert");
  const security = { mode: "true", ca_certificate: certificate, certificate_hostname: null, trust_server_certificate: true };

  await dialog.getByRole("button", { name: "Test connection", exact: true }).click();
  await expect.poll(async () => (await recorded(page)).tests[0]?.security).toEqual(security);
  await expectCertificateNotice(alert, caWithTrustHint);
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect.poll(async () => (await recorded(page)).edits[0]?.security).toEqual(security);
  await expectCertificateNotice(alert, caWithTrustHint);
  await expect(dialog.getByLabel("CA certificate", { exact: true })).toHaveValue(certificate);
  if (shots) {
    await alert.scrollIntoViewIfNeeded();
    await dialog.screenshot({ path: join(shots, "settings-refused.png"), animations: "disabled" });
  }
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

const preferWithCa = {
  provider: "PostgreSQL", input: "postgres://reader:password@orders.example.test/orders?sslmode=prefer&sslrootcert=/tmp/orders-ca.pem",
  security: { ...verified, mode: "prefer" }, defaultMode: "verify-full", port: 5432,
  hint: formatMessage(english["core.connection_security.ca_unused_hint"], caOption, english._meta),
};
const strictWithTrust = {
  provider: "SQL Server", input: "mssql://reader:password@orders.example.test/orders?encrypt=strict&trustServerCertificate=true",
  security: { ...verified, mode: "strict", ca_certificate: null, trust_server_certificate: true }, defaultMode: "true", port: 1433,
  hint: formatMessage(english["core.connection_security.trust_override_unsupported_hint"], {
    ...trustOption, mode: english["ui.connection_security.mode.strict"],
  }, english._meta),
};
const rawRefusals = [preferWithCa, strictWithTrust];

async function expectCertificateNotice(alert: Locator, hint: string) {
  await expect(alert.locator("b")).toHaveText(unsupportedCertificates(hint).message);
  await expect(alert.locator("b + div")).toHaveText(hint);
}

async function expectRawRefusal(page: Page) {
  const form = page.locator(".new-conn");
  await expect(form.locator(".connection-security")).toHaveCount(0);
  await expect(form.locator(".test-result-ok")).toHaveCount(0);
}

async function expectParseRefusal(page: Page, hint: string | null) {
  const form = page.locator(".new-conn");
  const refusal = form.locator(".new-conn-help[role=alert]");
  const { message } = unsupportedCertificates(hint);
  await expect(refusal).toBeVisible();
  await expect(refusal.locator(":scope > *")).toHaveCount(hint ? 1 : 0);
  if (hint) await expect(refusal.locator(":scope > br")).toHaveCount(1);
  await expect(form.getByRole("textbox", { name: "Connection string" })).toHaveAccessibleDescription(hint ? `${message} ${hint}` : message);
  if (!hint) await expect(refusal).toHaveText(message);
  await expectRawRefusal(page);
  await expect(form.locator(".form-grid")).toHaveCount(0);
}

for (const example of rawRefusals) {
  test(`${example.provider} raw TLS refusal at Parse shows its message and hint by the pasted input`, async ({ page }) => {
    await install(page, "new", { ...example, phase: "parse" });
    await pasteConnection(page, example.provider, example.input);
    await expectParseRefusal(page, example.hint);
    await expect(page.getByRole("button", { name: "Test", exact: true })).toHaveCount(0);
    await expect(page.getByRole("button", { name: "Connect and scan", exact: true })).toHaveCount(0);
    expect(await recorded(page)).toMatchObject({ newTests: [], adds: [] });
  });

  test(`${example.provider} raw TLS refusal at Test and Connect preflight hides the policy and prevents Add`, async ({ page }) => {
    await install(page, "new", { ...example, phase: "test" });
    await pasteConnection(page, example.provider, example.input);
    await expect(page.getByLabel("TLS mode", { exact: true })).toHaveValue(example.security.mode!);
    await page.getByRole("button", { name: "Test", exact: true }).click();
    const alert = page.locator(".new-conn").getByRole("alert");
    await expectCertificateNotice(alert, example.hint);
    await expectRawRefusal(page);
    await page.getByRole("button", { name: "Connect and scan", exact: true }).click();
    await expect.poll(async () => (await recorded(page)).newTests.length).toBe(2);
    await expectCertificateNotice(alert, example.hint);
    await expectRawRefusal(page);
    const payloads = await recorded(page);
    for (const payload of payloads.newTests) {
      expect(payload.input).toBe(example.input);
      expect(payload).not.toHaveProperty("security");
    }
    expect(payloads.adds).toEqual([]);
  });
}

test("a generic certificate refusal at Parse renders just the message", async ({ page }) => {
  await install(page, "new", { ...strictWithTrust, phase: "parse", hint: null });
  await pasteConnection(page, strictWithTrust.provider, "mssql://reader@orders.example.test/orders");
  await expectParseRefusal(page, null);
});

test("the browser demo refuses all four pasted TLS combinations before any connection work", async ({ page }) => {
  await page.goto("/");
  const inputs = [
    ...rawRefusals.map(({ input }) => input),
    "mssql://reader@orders.example.test/orders?encrypt=true&trustServerCertificate=true&trustServerCertificateCA=/tmp/orders-ca.pem",
    "postgres://reader@orders.example.test/orders?sslmode=require&sslrootcert=system",
    "mssql://reader:password@orders.example.test/orders?encrypt=yes&trustServerCertificate=true",
  ];
  const replies = await page.evaluate(async ({ apiPath, inputs }) => {
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const client = await api();
    return await Promise.all(inputs.map(async (input) => {
      const draft: NewConnection = {
        input, name: "orders", environment: "development", engine: null, database: null, user: null,
        password: null, password_env: null, auth: null,
      };
      return (await Promise.allSettled([
        client.parseConnection(input, null, false),
        client.parseConnection(input, null, true),
        client.testConnection(draft),
        client.addConnection(draft),
      ])).map((reply) => reply.status === "rejected" ? reply.reason : null);
    }));
  }, { apiPath, inputs });
  const expected = [
    ...rawRefusals.map(({ hint }) => unsupportedCertificates(hint)),
    unsupportedCertificates(caWithTrustHint),
    unsupportedCertificates(formatMessage(english["core.connection_security.system_ca_needs_identity_hint"], caOption, english._meta)),
    { code: "unsupported", message: english["ui.demo_api.unsupported"], hint: null },
  ];
  expect(replies).toEqual(expected.map((reply) => Array(4).fill(reply)));
  await pasteConnection(page, strictWithTrust.provider, strictWithTrust.input);
  await expectParseRefusal(page, strictWithTrust.hint);
  if (shots) await page.locator(".new-conn").screenshot({ path: join(shots, "new-connection-refused.png"), animations: "disabled" });
});
