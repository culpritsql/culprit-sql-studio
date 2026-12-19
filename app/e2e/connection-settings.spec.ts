import { expect, test, type Page } from "@playwright/test";
import english from "../../locales/en.json" with { type: "json" };
import { cardAction } from "./demo";
import type { Engine } from "../src/gen/Engine";
import type { NewConnection } from "../src/gen/NewConnection";
import type { ConnectionSettings } from "../src/gen/ConnectionSettings";
import type { SavedConnectionTarget } from "../src/lib/saved-target";

/** Tests exercise the real forms. Only database probes and the demo's unavailable parser are supplied here. */
async function installTestApi(page: Page) {
  await page.evaluate(async () => {
    const apiModule = "/src/lib/api.ts";
    const factsModule = "/src/lib/engines.ts";
    const { api } = await import(apiModule);
    const { connectionSecurityFacts } = await import(factsModule);
    const client = await api();
    const observed = { newDrafts: [] as NewConnection[], edits: [] as ConnectionSettings[], aborted: false, slow: false };
    Object.assign(window, { connectionSettingsTest: observed });
    client.parseConnection = async (input: string, engine: Engine | null) => {
      const file = engine === "sqlite";
      const facts = engine ? connectionSecurityFacts(engine) : null;
      const url = file ? null : new URL(input);
      const mode = url?.searchParams.get("ssl-mode") ?? url?.searchParams.get("sslmode") ?? null;
      return {
        engine, host: file ? "" : url!.hostname, port: url?.port ? Number(url.port) : null,
        database: file ? input : url!.pathname.slice(1), user: file ? null : url!.username,
        auth: file ? "none" : "password", has_password: false, display: input,
        suggested_name: "test-connection", environment: file ? "local" : "development",
        security: facts ? { settings: { mode, ca_certificate: null, trust_server_certificate: false, certificate_hostname: null }, default_mode: facts.default_mode, effective_mode: mode ?? facts.default_mode, requires_verified_tls: false } : undefined,
      };
    };
    client.testConnection = async (input: NewConnection) => {
      observed.newDrafts.push(structuredClone(input));
      if (input.security?.mode !== "DISABLED") throw { code: "connection_failed", message: "The server does not support TLS", hint: "Review this connection’s TLS settings.", detail: "connection-security" };
      return { engine: "mysql", product: "MariaDB", database: "orders" };
    };
    client.testConnectionSettings = async (_target: SavedConnectionTarget, settings: ConnectionSettings, signal?: AbortSignal) => {
      observed.edits.push(structuredClone(settings));
      if (observed.slow) await new Promise<void>((_resolve, reject) => signal?.addEventListener("abort", () => { observed.aborted = true; reject(new DOMException("Canceled", "AbortError")); }, { once: true }));
      return { engine: "mysql", product: "MariaDB", database: "orders" };
    };
  });
}

async function openSettings(page: Page, name = "mysql-demo") {
  await cardAction(page, name, "Edit connection");
  return page.getByRole("dialog", { name: "Edit connection", exact: true });
}

const additiveTrustDescription = "Trusted in addition to the system’s certificate authorities.";

async function expectCaDescription(scope: Page | ReturnType<Page["getByRole"]>, additive: boolean) {
  await scope.getByText("Certificate options", { exact: true }).click();
  const certificate = scope.getByLabel("CA certificate", { exact: true });
  await expect(certificate).toBeVisible();
  await expect(certificate).toHaveAccessibleDescription(additive ? additiveTrustDescription : "");
  const note = scope.getByText(additiveTrustDescription, { exact: true });
  if (additive) await expect(note).toBeVisible();
  else await expect(note).toHaveCount(0);
}

test("Settings describes additive trust on the CA input", async ({ page }) => {
  for (const [connection, mode, additive] of [["mssql-demo", "strict", true], ["pg-demo", "verify-full", false]] as const) {
    await page.goto("/");
    const dialog = await openSettings(page, connection);
    await dialog.getByLabel("TLS mode", { exact: true }).selectOption(mode);
    await expectCaDescription(dialog, additive);
  }
});

test("Add describes additive trust on the CA input", async ({ page }) => {
  for (const [label, scheme, mode, additive] of [
    ["SQL Server", "mssql", "strict", true],
    ["PostgreSQL", "postgres", "verify-full", false],
  ] as const) {
    await page.goto("/");
    await installTestApi(page);
    await page.getByRole("button", { name: "New connection", exact: true }).click();
    await page.getByRole("button", { name: "Database type", exact: true }).click();
    await page.getByRole("listbox").getByRole("option").filter({ hasText: label }).click();
    await page.getByLabel("Connection string", { exact: true }).fill(`${scheme}://reader@orders.example.test/orders`);
    await page.getByLabel("TLS mode", { exact: true }).selectOption(mode);
    await expectCaDescription(page, additive);
  }
});

for (const [engine, label, input, options] of [
  ["mssql", "SQL Server", "mssql://reader@db.example.com/orders", 4],
  ["postgres", "PostgreSQL", "postgres://reader@db.example.com/orders", 6],
  ["yugabyte", "YugabyteDB", "yugabyte://reader@db.example.com/orders", 6],
  ["mysql", "MySQL / MariaDB", "mariadb://reader@db.example.com/orders", 6],
  ["clickhouse", "ClickHouse", "clickhouse://reader@db.example.com:8443/orders", 3],
  ["sqlite", "SQLite", "/tmp/orders.db", 0],
] as const) {
  test(`New ${label} connections expose only their supported security controls`, async ({ page }) => {
    await page.goto("/"); await installTestApi(page);
    await page.getByRole("button", { name: "New connection", exact: true }).click();
    await page.getByRole("button", { name: "Database type", exact: true }).click();
    await page.getByRole("option").filter({ hasText: label }).click();
    await page.getByLabel(engine === "sqlite" ? "Database file" : "Connection string", { exact: true }).fill(input);
    if (engine === "sqlite") {
      await expect(page.getByText("SQLite opens a local file. Network TLS settings do not apply.")).toBeVisible();
      await expect(page.getByLabel("TLS mode", { exact: true })).toHaveCount(0);
    } else {
      await expect(page.getByLabel("TLS mode", { exact: true })).toBeVisible();
      await expect(page.getByLabel("TLS mode", { exact: true }).locator("option")).toHaveCount(options);
    }
  });
}

test("only the current pasted route can supply defaults after a delayed preview", async ({ page }) => {
  await page.goto("/");
  await installTestApi(page);
  await page.evaluate(async () => {
    const path = "/src/lib/api.ts";
    const { api } = await import(path) as typeof import("../src/lib/api");
    const client = await api();
    const parse = client.parseConnection;
    client.parseConnection = async (...args) => {
      const current = await parse(...args);
      if (current.database !== "old") return current;
      const response = Promise.withResolvers<void>();
      Object.assign(window, { releasePreview: () => response.resolve() });
      await response.promise;
      return { ...current, suggested_name: "retired name" };
    };
  });
  await page.getByRole("button", { name: "New connection", exact: true }).click();
  await page.getByRole("button", { name: "Database type", exact: true }).click();
  await page.getByRole("option").filter({ hasText: "MySQL / MariaDB" }).click();
  const input = page.getByLabel("Connection string", { exact: true });
  await input.fill("mariadb://reader@db.example.com/old?ssl-mode=DISABLED");
  await page.waitForFunction(() => "releasePreview" in window);
  await input.fill("mariadb://reader@db.example.com/current?ssl-mode=REQUIRED");
  const mode = page.getByLabel("TLS mode", { exact: true });
  await expect(mode).toHaveValue("REQUIRED");
  const name = page.locator(".new-conn .form-grid input").first();
  await name.fill("chosen-name");
  await page.evaluate(() => (window as Window & typeof globalThis & { releasePreview(): void }).releasePreview());
  await expect(mode).toHaveValue("REQUIRED");
  await expect(name).toHaveValue("chosen-name");
  await expect(page.locator(".new-conn .new-conn-help")).toContainText("/current");
});

test("a late file selection cannot replace a manually corrected database path", async ({ page }) => {
  await page.goto("/");
  await installTestApi(page);
  await page.evaluate(async () => {
    const path = "/src/lib/api.ts";
    const client = await (await import(path) as typeof import("../src/lib/api")).api();
    client.chooseDatabaseFile = async () => {
      const choice = Promise.withResolvers<string>();
      Object.assign(window, { settlePath: () => choice.resolve("stale.db") });
      return choice.promise;
    };
  });
  await page.getByRole("button", { name: "New connection", exact: true }).click();
  await page.getByRole("button", { name: "Database type", exact: true }).click();
  await page.getByRole("option").filter({ hasText: "SQLite" }).click();
  const form = page.locator(".new-conn");
  const field = form.getByLabel("Database file", { exact: true });
  const choose = form.getByRole("button", { name: english["ui.new_connection_form.choose_file"], exact: true });
  await choose.click();
  await page.waitForFunction(() => "settlePath" in window);
  await expect(choose).toBeDisabled();
  await field.fill("current.db");
  await expect(choose).toBeEnabled();
  await page.evaluate(() => (window as typeof window & { settlePath(): void }).settlePath());
  await expect(form.getByRole("button", { name: "Test", exact: true })).toBeEnabled();
  await expect(field).toHaveValue("current.db");
});

async function newDraft(page: Page) {
  await page.goto("/");
  await installTestApi(page);
  await page.getByRole("button", { name: "New connection", exact: true }).click();
  await page.getByRole("button", { name: "Database type", exact: true }).click();
  await page.getByRole("option").filter({ hasText: "MySQL / MariaDB" }).click();
  const form = page.locator(".new-conn");
  await form.getByLabel("Connection string", { exact: true }).fill("mariadb://db.example.test/orders");
  await expect(form.getByLabel("User", { exact: true })).toBeVisible();
  return form;
}

test("a new draft keeps supplemental credentials only for their intended target", async ({ page }) => {
  const form = await newDraft(page);
  const user = form.getByLabel("User", { exact: true });
  const password = form.getByLabel("Password", { exact: true });
  await user.fill("reader");
  await password.fill("draft-only");
  await form.getByLabel("Name", { exact: true }).fill("my orders");
  await expect(password).toHaveValue("draft-only");
  await form.getByLabel("Connection string", { exact: true }).fill("mariadb://other.example.test/orders");
  await expect(password).toHaveValue("");
  await expect(user).toHaveValue("");
  await user.fill("second");
  await password.fill("second-only");
  await user.fill("different");
  await expect(password).toHaveValue("");
  await password.fill("direct-only");
  await form.getByRole("checkbox", { name: /SSH jump host/ }).check();
  await expect(password).toHaveValue("");
  await form.getByLabel("SSH host or alias", { exact: true }).fill("jump");
  await password.fill("jump-only");
  await form.getByLabel("SSH host or alias", { exact: true }).fill("other");
  await expect(password).toHaveValue("");
  await expect(form.getByLabel("Name", { exact: true })).toHaveValue("my orders");
});

test("a new draft reports an out-of-range SSH port and can retry without a lost rejection", async ({ page }) => {
  const failures: Error[] = [];
  page.on("pageerror", (error) => failures.push(error));
  const form = await newDraft(page);
  await form.getByRole("checkbox", { name: /SSH jump host/ }).check();
  await form.getByLabel("SSH host or alias", { exact: true }).fill("jump");
  await form.getByText("Identity file & port", { exact: true }).click();
  const port = form.getByLabel("SSH port", { exact: true });
  await port.fill("65536");
  const probe = form.getByRole("button", { name: "Test", exact: true });
  await probe.click();
  await expect(form).toContainText(english["ui.ssh.port_range"]);
  const drafts = () => page.evaluate(() =>
    (window as unknown as { connectionSettingsTest: { newDrafts: NewConnection[] } }).connectionSettingsTest.newDrafts);
  expect(await drafts()).toHaveLength(0);
  await port.fill("2222");
  await form.getByLabel("TLS mode", { exact: true }).selectOption("DISABLED");
  await probe.click();
  await expect(form.locator(".test-result-ok")).toContainText("MariaDB");
  expect((await drafts()).map((draft) => draft.ssh?.port)).toEqual([2222]);
  expect(failures).toEqual([]);
});

test("A new connection can recover from TLS failure and override its pasted mode", async ({ page }) => {
  await page.goto("/"); await installTestApi(page);
  await page.getByRole("button", { name: "New connection", exact: true }).click();
  await page.getByRole("button", { name: "Database type", exact: true }).click(); await page.getByRole("option").filter({ hasText: "MySQL / MariaDB" }).click();
  await page.getByLabel("Connection string", { exact: true }).fill("mariadb://reader@db.example.com/orders?ssl-mode=REQUIRED");
  const mode = page.getByLabel("TLS mode", { exact: true });
  await expect(mode).toHaveValue("REQUIRED");
  await page.getByRole("button", { name: "Test", exact: true }).click();
  await page.getByRole("button", { name: "Configure TLS", exact: true }).click();
  await expect(mode).toBeFocused();
  await mode.selectOption("DISABLED");
  await expect(page.getByText("Database traffic will not be encrypted. Choose this only when you trust the network.")).toBeVisible();
  await page.getByRole("button", { name: "Test", exact: true }).click();
  await expect(page.locator(".new-conn .test-result-ok")).toContainText("MariaDB");
  expect(await page.evaluate(() => (window as unknown as { connectionSettingsTest: { newDrafts: NewConnection[] } }).connectionSettingsTest.newDrafts.at(-1)?.security?.mode)).toBe("DISABLED");
});

test("Testing and cancelling a saved draft preserves it; saving persists the policy and environment", async ({ page }) => {
  await page.goto("/"); await installTestApi(page);
  let dialog = await openSettings(page);
  await dialog.getByLabel("TLS mode", { exact: true }).selectOption("DISABLED");
  await expect(dialog.getByText("Unsaved changes", { exact: true })).toBeVisible();
  await dialog.getByRole("button", { name: "Test connection", exact: true }).click();
  await expect(dialog.getByText("Connection succeeded · MariaDB · orders")).toBeVisible();
  await dialog.getByRole("button", { name: "Cancel", exact: true }).last().click();
  dialog = await openSettings(page);
  await expect(dialog.getByLabel("TLS mode", { exact: true })).toHaveValue("");
  await dialog.getByLabel("TLS mode", { exact: true }).selectOption("DISABLED");
  await dialog.getByRole("radio", { name: english["ui.environments.staging"], exact: true }).click();
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden();
  dialog = await openSettings(page);
  await expect(dialog.getByLabel("TLS mode", { exact: true })).toHaveValue("DISABLED");
  await expect(dialog.getByRole("radio", { name: english["ui.environments.staging"], exact: true })).toHaveAttribute("aria-checked", "true");
  await page.keyboard.press("Escape");
  await expect(page.getByRole("button", { name: "More actions for mysql-demo", exact: true })).toBeFocused();
});

test("Editing or closing a draft aborts its pending connection test", async ({ page }) => {
  await page.goto("/"); await installTestApi(page);
  await page.evaluate(() => { (window as unknown as { connectionSettingsTest: { slow: boolean } }).connectionSettingsTest.slow = true; });
  const dialog = await openSettings(page);
  await dialog.getByRole("button", { name: "Test connection", exact: true }).click();
  await expect(dialog.getByRole("button", { name: "Testing…", exact: true })).toBeVisible();
  await dialog.getByLabel("TLS mode", { exact: true }).selectOption("DISABLED");
  await expect.poll(() => page.evaluate(() => (window as unknown as { connectionSettingsTest: { aborted: boolean } }).connectionSettingsTest.aborted)).toBe(true);
  await expect(dialog.getByRole("button", { name: "Test connection", exact: true })).toBeEnabled();
  await dialog.getByRole("button", { name: "Test connection", exact: true }).click();
  await page.keyboard.press("Escape");
  await expect(dialog).toBeHidden();
});

test("SQL Server certificate settings and SQLite's file state remain usable on a narrow screen", async ({ page }) => {
  await page.goto("/"); await page.setViewportSize({ width: 420, height: 760 });
  const dialog = await openSettings(page, "mssql-demo");
  await dialog.getByText("Certificate options", { exact: true }).click();
  await dialog.getByLabel("Trust server certificate", { exact: true }).check();
  await dialog.getByLabel("TLS mode", { exact: true }).selectOption("strict");
  await expect(dialog.getByLabel("Trust server certificate", { exact: true })).toBeDisabled();
  await expect(dialog.getByLabel("Trust server certificate", { exact: true })).not.toBeChecked();
  expect(await dialog.evaluate((element) => element.scrollWidth <= element.clientWidth)).toBe(true);
  await page.keyboard.press("Escape");
  const sqlite = await openSettings(page, "sqlite-demo");
  await expect(sqlite.getByLabel("TLS mode", { exact: true })).toHaveCount(0);
  await expect(sqlite.getByText("Database file", { exact: true })).toBeVisible();
  await expect(sqlite.getByText("Server", { exact: true })).toHaveCount(0);
  await expect(sqlite.getByText("SQLite opens a local file. Network TLS settings do not apply.")).toBeVisible();
});


test("Imported connections retain their mode and cloud connections enforce verified TLS in the editor", async ({ page }) => {
  await page.goto("/");
  await page.evaluate(async () => {
    const apiModule = "/src/lib/api.ts"; const storeModule = "/src/lib/store.ts";
    const { api } = await import(apiModule); const { loadConnections } = await import(storeModule);
    const client = await api();
    const imported = (await client.importCandidates(null)).find((candidate: import("../src/gen/ImportCandidate").ImportCandidate) => candidate.alias === "billing");
    const discovered = (await client.discoverAws(["shop-api"], ["us-east-1"])).items[0];
    await client.importConnections([{ alias: "imported-security", candidate_id: imported.candidate_id, environment: "development" }]);
    await client.addDiscovered([{ alias: "cloud-security", candidate_id: discovered.candidate_id, environment: "staging" }]);
    await loadConnections();
  });
  let dialog = await openSettings(page, "imported-security");
  await expect(dialog.getByLabel("TLS mode", { exact: true })).toHaveValue("false");
  await dialog.getByLabel("TLS mode", { exact: true }).selectOption("true");
  await dialog.getByRole("button", { name: "Save changes", exact: true }).click();
  await expect(dialog).toBeHidden();
  dialog = await openSettings(page, "imported-security");
  await expect(dialog.getByLabel("TLS mode", { exact: true })).toHaveValue("true");
  await page.keyboard.press("Escape");
  dialog = await openSettings(page, "cloud-security");
  await expect(dialog.getByText("This authentication method requires encryption with certificate and hostname verification.")).toBeVisible();
  await expect(dialog.getByLabel("TLS mode", { exact: true }).locator('option[value="disable"]')).toBeDisabled();
  await expect(dialog.getByLabel("TLS mode", { exact: true }).locator('option[value="require"]')).toBeDisabled();
});

test("The database picker presents each provider label in showcase order", async ({ page }) => {
  await page.goto("/");
  await page.getByRole("button", { name: "New connection", exact: true }).click();
  await page.getByRole("button", { name: "Database type", exact: true }).click();
  await expect(page.getByRole("listbox").getByRole("option")).toHaveText([
    "SQL Server", "PostgreSQL", "YugabyteDB", "MySQL / MariaDB", "SQLite", "ClickHouse",
  ]);
});
