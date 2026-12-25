import { expect, test } from "@playwright/test";
import planSamples from "../../fixtures/plan-samples.json" with { type: "json" };
import english from "../../locales/en.json" with { type: "json" };
import {
  archiveIncident, archiveState, assertNoNativeArchiveWork, fillArchiveForm, holdArchivePhase,
  installArchiveApi, leaveArchive, openArchives, releaseArchivePhase, selectArchive, selectArchiveResource,
} from "./archives";
import { section } from "./demo";
import { eventOpener } from "./native-events";

test("Archive web supports plan files and keeps native tools out of the palette and keyboard", async ({ page }) => {
  await page.route("/", async (route) => {
    const response = await route.fetch();
    const html = await response.text();
    await route.fulfill({ response, body: html.replace("<html", '<html data-culprit-archive-web="true"') });
  });
  await page.route("**/api/archive/connections", (route) => route.fulfill({ json: [] }));
  const plan = planSamples[0]!.plans[0]!;
  await page.route("**/api/plans/parse", (route) => route.fulfill({ json: plan }));
  await page.goto("/");
  const empty = page.getByText(english["ui.archives.none"], { exact: true });
  await expect(empty).toBeVisible();
  await expect(page.getByRole("button", { name: english["ui.archives.add"] })).toHaveCount(0);

  await page.keyboard.press("7");
  await expect(section(page)).toHaveText(english["ui.common.view.plans"]);
  await expect(page.getByRole("complementary").getByText(english["ui.archives.context"], { exact: true })).toBeVisible();
  await expect(page.getByRole("button", { name: english["ui.plans.welcome.open"] })).toBeVisible();
  await expect(eventOpener(page)).toHaveCount(0);
  await expect(page.getByText(english["ui.plans.welcome.from_queries"])).toHaveCount(0);
  const chooser = page.waitForEvent("filechooser");
  await page.keyboard.press("ControlOrMeta+o");
  await (await chooser).setFiles({ name: "saved-plan.json", mimeType: "application/json", buffer: Buffer.from(JSON.stringify(plan)) });
  await expect(page.locator(".plans-single")).toBeVisible();
  await expect(eventOpener(page)).toHaveCount(0);
  for (const key of ["1", "4", "6", "ControlOrMeta+r"]) {
    await page.keyboard.press(key);
    await expect(section(page)).toHaveText(english["ui.common.view.plans"]);
  }
  await page.keyboard.press("ControlOrMeta+k");
  const palette = page.getByRole("dialog", { name: english["ui.palette.label"], exact: true });
  await expect(palette.getByRole("option", { name: english["ui.palette.open_plan"] })).toBeVisible();
  for (const name of [
    english["ui.palette.view.connections"], english["ui.palette.add_connection"], english["ui.palette.view.dashboard"],
    english["ui.palette.view.live"], english["ui.palette.view.editor"], english["ui.palette.new_tab"],
    english["ui.palette.scan_now"], english["ui.palette.check_updates"],
  ]) {
    await expect(palette.getByRole("option", { name })).toHaveCount(0);
  }
  await palette.getByRole("option", { name: english["ui.archives.title"], exact: true }).click();
  await expect(empty).toBeVisible();
});

test("an archive-only user saves typed roles and investigates published originals with escaped causal roles and retained history", async ({ page }, info) => {
  await installArchiveApi(page, { saved: false });
  await openArchives(page);
  await expect(page.getByRole("complementary").getByRole("button", { name: english["ui.common.view.dashboard"], exact: true })).toHaveCount(0);
  const welcome = page.locator(".archives .workspace-welcome");
  await expect(welcome.getByRole("heading", { name: english["ui.archives.welcome.heading"] })).toBeVisible();
  await expect(welcome.getByText("Azure Blob Storage or Amazon S3", { exact: true })).toBeVisible();
  await page.screenshot({ path: info.outputPath("archives-landing.png") });
  const addArchive = welcome.getByRole("button", { name: english["ui.archives.add"], exact: true });
  await addArchive.focus();
  await page.keyboard.press("Enter");
  await expect(page.getByRole("textbox", { name: english["ui.connection_card.name"], exact: true })).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(addArchive).toBeFocused();
  await addArchive.click();
  const form = await fillArchiveForm(page);
  await expect(form.locator("textarea")).toHaveCount(0);
  await form.getByRole("button", { name: english["ui.common.save"], exact: true }).click();
  await expect(form).toBeHidden();
  await expect.poll(async () => (await archiveState(page)).resources.length).toBe(1);
  const draft = (await archiveState(page)).drafts[0]!;
  expect(draft).toEqual({
    name: "Typed archive", password: "fixture-private-password",
    settings: {
      pipeline: "pipeline", shard: "shard-0",
      warehouse: { kind: "clickhouse", endpoint: "https://warehouse.example", database: "telemetry", username: "archive_reader", credential_name: "warehouse-reader" },
      recovery: { kind: "azure-blob", account: "ownedarchive", container: "originals", prefix: "pipeline/shard", authentication: { name: "original-reader", tenant: "aaaaaaaa-1111-2222-3333-bbbbbbbbbbbb" } },
    },
  });
  await selectArchiveResource(page);
  expect(await page.locator(".archives").getByRole("button", { name: /^orders-alpha ·/ }).evaluate((node) => node.scrollHeight <= node.clientHeight + 1)).toBe(true);
  await expect(page.locator(".archives")).toContainText(english["ui.archives.native_clock_unknown"]);
  await expect(page.locator(".archives")).toContainText(english["ui.common.read_partial"]);
  await page.locator(".archives").getByRole("button", { name: english["ui.archives.investigate"], exact: true }).click();
  const incident = archiveIncident(page);
  await expect(incident).toContainText("SELECTED:2026-11-22T10:00:00.000Z");
  await expect(incident).toContainText(english["ui.archives.caller_limit"]);
  await page.screenshot({ path: info.outputPath("archive-originals-default.png") });
  const limits = incident.locator(":scope > details > summary").filter({ hasText: english["ui.memory_failures.limitations"] }).locator("..");
  await expect(limits).toHaveJSProperty("open", false);
  await limits.locator(":scope > summary").focus();
  await page.keyboard.press("Enter");
  await expect(limits).toHaveJSProperty("open", true);
  await expect(limits).toContainText("Original schema context unavailable");
  for (const key of ["ui.archives.affected", "ui.archives.culprits", "ui.archives.candidates"] as const) {
    const entries = incident.locator("summary").filter({ hasText: english[key] }).first();
    await entries.focus();
    await page.keyboard.press("Enter");
    const group = incident.getByRole("region", { name: english[key], exact: true });
    // Of the culprit, only the reason for its missing SQL is there, and that isn't code.
    const shown = key === "ui.archives.culprits" ? group.getByText(english["ui.archives.sql_unknown"], { exact: true }) : group.locator("pre");
    await expect(shown).toBeVisible();
  }
  await expect(incident.getByRole("region", { name: english["ui.archives.affected"], exact: true })).toContainText("SELECT affected");
  const candidate = incident.getByRole("region", { name: english["ui.archives.candidates"], exact: true });
  await expect(candidate).toContainText("SELECT candidate");
  await expect(candidate).toContainText("<script>candidate</script>");
  const culprit = incident.getByRole("region", { name: english["ui.archives.culprits"], exact: true });
  await expect(culprit).toContainText(english["ui.archives.sql_unknown"]);
  await expect(culprit).not.toContainText("SELECT");
  await expect(culprit).toContainText("Presentation-only blocking-owner role; acquiring SQL is unavailable");
  await expect(incident).toContainText("<script>native-client</script>");
  await expect(incident.getByRole("region", { name: english["ui.archives.affected"], exact: true })).toContainText("<img src=x onerror=alert(1)>");
  await expect(incident.locator("img, script, button.danger")).toHaveCount(0);
  await expect(incident.getByRole("button", { name: /kill|interrupt/i })).toHaveCount(0);
  const history = incident.locator(":scope > details").filter({ hasText: english["ui.archives.history"] });
  await history.locator(":scope > summary").focus();
  await page.keyboard.press("Space");
  await expect(history).toHaveJSProperty("open", true);
  await expect(history.getByRole("region", { name: english["view.incident_history.title"], exact: true })).toBeVisible();
  await page.setViewportSize({ width: 390, height: 844 });
  expect(await page.locator(".archives").evaluate((node) => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
  expect(await page.locator(".archives").evaluate((node) => node.clientWidth >= window.innerWidth * 0.9)).toBe(true);
  await page.screenshot({ path: info.outputPath("archive-originals-narrow.png") });
  await assertNoNativeArchiveWork(page);
});

test("changing archive and around time retires delayed originals before their late results can replace the selection", async ({ page }) => {
  await installArchiveApi(page);
  await openArchives(page);
  await holdArchivePhase(page, "resources");
  await selectArchive(page);
  await expect.poll(async () => (await archiveState(page)).resources.length).toBe(1);
  const oldResource = (await archiveState(page)).resources[0]!;
  await selectArchive(page, "Archive Beta");
  await expect(page.locator(".archives").getByRole("button", { name: /^orders-beta ·/ })).toBeVisible();
  await expect.poll(async () => (await archiveState(page)).commands.some((call) => call.command === "cancel_warehouse_read" && call.requestId === oldResource.requestId)).toBe(true);
  await releaseArchivePhase(page, "resources", "STALE_RESOURCE");
  await expect.poll(async () => (await archiveState(page)).finished.resources).toBe(2);
  await expect(page.locator(".archives")).not.toContainText("STALE_RESOURCE");
  await selectArchiveResource(page, "orders-beta");
  await holdArchivePhase(page, "incident");
  const investigate = page.locator(".archives").getByRole("button", { name: english["ui.archives.investigate"], exact: true });
  await investigate.click();
  await expect.poll(async () => (await archiveState(page)).incidents.length).toBe(1);
  const oldIncident = (await archiveState(page)).incidents[0]!;
  await page.locator(".archives").getByLabel(english["ui.archives.around"], { exact: true }).fill("2026-11-22T10:01");
  await expect.poll(async () => (await archiveState(page)).commands.some((call) => call.command === "cancel_warehouse_read" && call.requestId === oldIncident.requestId)).toBe(true);
  await releaseArchivePhase(page, "incident", "STALE_AROUND");
  await expect(investigate).toBeEnabled();
  await expect(page.locator(".archives")).not.toContainText("STALE_AROUND");
  await investigate.click();
  await expect(archiveIncident(page)).toContainText("SELECTED:2026-11-22T10:01:00.000Z");
  const selected = (await archiveState(page)).incidents[1]!;
  expect(selected.connection.name).toBe("Archive Beta");
  expect(selected.resource.database).toBe("c".repeat(64));
  expect(selected.around).toBe("2026-11-22T10:01:00.000Z");
  await assertNoNativeArchiveWork(page);
});

test("Archives isolates a populated native palette and retires pending work when the user leaves", async ({ page }) => {
  await installArchiveApi(page, { nativeView: true });
  const palette = page.getByRole("dialog", { name: english["ui.palette.label"], exact: true });
  const runSaved = english["ui.palette.run_saved"].replace("{name}", "Archive forbidden saved query");
  await page.keyboard.press("ControlOrMeta+k");
  await expect(palette).toBeVisible();
  await expect(palette.getByRole("option", { name: english["ui.palette.scan_now"] })).toBeVisible();
  await expect(palette.getByRole("option", { name: english["ui.palette.view.live"], exact: true })).toBeVisible();
  await expect(palette.getByRole("option", { name: runSaved })).toBeVisible();
  await page.keyboard.press("Escape");
  await openArchives(page);
  await page.keyboard.press("ControlOrMeta+k");
  await expect(palette).toBeVisible();
  await expect(palette.getByRole("option", { name: english["ui.palette.scan_now"] })).toHaveCount(0);
  await expect(palette.getByRole("option", { name: english["ui.palette.view.live"], exact: true })).toHaveCount(0);
  await expect(palette.getByRole("option", { name: runSaved })).toHaveCount(0);
  await expect(palette.getByRole("option", { name: english["ui.palette.deadlocks"] })).toHaveCount(0);
  await expect(palette.getByRole("option", { name: "mssql-demo" })).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(page.locator(".scan-status")).toHaveCount(0);
  await selectArchive(page);
  await selectArchiveResource(page);
  await holdArchivePhase(page, "incident");
  await page.locator(".archives").getByRole("button", { name: english["ui.archives.investigate"], exact: true }).click();
  await expect.poll(async () => (await archiveState(page)).incidents.length).toBe(1);
  const old = (await archiveState(page)).incidents[0]!;
  await leaveArchive(page);
  await expect(page.locator(".archives")).toHaveCount(0);
  await expect.poll(async () => (await archiveState(page)).commands.some((call) => call.command === "cancel_warehouse_read" && call.requestId === old.requestId)).toBe(true);
  await releaseArchivePhase(page, "incident", "STALE_LEAVE");
  await expect.poll(async () => (await archiveState(page)).finished.incident).toBe(1);
  await expect(page.getByRole("main")).not.toContainText("STALE_LEAVE");
  await openArchives(page);
  await holdArchivePhase(page, "save");
  await page.locator(".archives").getByRole("button", { name: english["ui.archives.add"], exact: true }).click();
  const form = await fillArchiveForm(page, "Late saved archive");
  await form.getByRole("button", { name: english["ui.common.save"], exact: true }).click();
  await expect.poll(async () => (await archiveState(page)).drafts.length).toBe(1);
  const reads = (await archiveState(page)).resources.length;
  await leaveArchive(page);
  await releaseArchivePhase(page, "save");
  await expect.poll(async () => (await archiveState(page)).finished.save).toBe(1);
  await openArchives(page);
  await expect(page.locator(".archives").getByRole("button", { name: /^Late saved archive ·/ })).toBeVisible();
  expect((await archiveState(page)).resources.length).toBe(reads);
  await expect(archiveIncident(page)).toHaveCount(0);
  await assertNoNativeArchiveWork(page, ["mssql-demo"]);
});

test("cancel during pending registration dispatches no archive read and does not poison the next selection", async ({ page }) => {
  await installArchiveApi(page);
  await openArchives(page);
  await holdArchivePhase(page, "begin");
  await selectArchive(page);
  await expect.poll(async () => (await archiveState(page)).commands.filter((call) => call.command === "begin_warehouse_read").length).toBe(1);
  const before = await archiveState(page);
  const pending = before.commands.find((call) => call.command === "begin_warehouse_read")!;
  await leaveArchive(page);
  await releaseArchivePhase(page, "begin");
  await expect.poll(async () => (await archiveState(page)).commands.some((call) => call.command === "cancel_warehouse_read" && call.requestId === pending.requestId)).toBe(true);
  expect((await archiveState(page)).resources).toHaveLength(0);
  expect((await archiveState(page)).incidents).toHaveLength(0);
  await openArchives(page);
  await selectArchive(page, "Archive Beta");
  await expect(page.locator(".archives").getByRole("button", { name: /^orders-beta ·/ })).toBeVisible();
  const after = await archiveState(page);
  expect(after.resources).toHaveLength(1);
  expect(after.resources[0]!.connection.name).toBe("Archive Beta");
  expect(after.resources[0]!.requestId).not.toBe(pending.requestId);
  await assertNoNativeArchiveWork(page);
});

test("the archive welcome page and editors agree on installed adapters", async ({ page }) => {
  await installArchiveApi(page, { saved: false, readers: [["clickhouse", "unknown-reader"], ["s3"]] });
  await openArchives(page);
  const welcome = page.locator(".archives .workspace-welcome");
  await expect(welcome.getByText(english["ui.archives.clickhouse"], { exact: true })).toBeVisible();
  await expect(welcome.getByText(english["ui.archives.s3"], { exact: true })).toBeVisible();
  await expect(welcome).not.toContainText(english["ui.archives.adx"]);
  await expect(welcome).not.toContainText(english["ui.archives.azure_blob"]);
  await welcome.getByRole("button", { name: english["ui.archives.add"] }).click();
  const selectors = page.getByRole("form", { name: english["ui.archives.add"] }).getByRole("combobox");
  await expect(selectors).toHaveCount(2);
  await expect(selectors.nth(0).locator("option")).toHaveText([english["ui.archives.clickhouse"]]);
  await expect(selectors.nth(1).locator("option")).toHaveText([english["ui.archives.s3"]]);
});

test("archive setup groups the provider-specific fields and returns keyboard focus on cancel", async ({ page }, info) => {
  await installArchiveApi(page, { saved: false });
  await openArchives(page);
  const add = page.locator(".archives").getByRole("button", { name: english["ui.archives.add"], exact: true });
  await add.click();
  const form = page.getByRole("form", { name: english["ui.archives.add"] });
  const warehouse = form.getByRole("group", { name: english["ui.archives.form_warehouse"], exact: true });
  const originals = form.getByRole("group", { name: english["ui.archives.form_originals"], exact: true });
  await expect(form.getByLabel(english["ui.connection_card.name"], { exact: true })).toBeFocused();
  await expect(warehouse.getByLabel(english["ui.archives.tenant"])).toBeVisible();
  await page.screenshot({ path: info.outputPath("archive-setup.png") });
  const store = warehouse.getByRole("combobox");
  await store.selectOption("clickhouse");
  const password = warehouse.getByLabel(english["ui.new_connection_form.password"], { exact: true });
  const user = warehouse.getByLabel(english["ui.new_connection_form.user"], { exact: true });
  await user.fill("reader");
  await password.fill("example-password");
  await store.selectOption("adx");
  await expect(password).toHaveCount(0);
  await store.selectOption("clickhouse");
  await expect(password).toHaveValue("");
  await expect(user).toHaveValue("");
  await store.selectOption("adx");
  await originals.getByLabel(english["ui.archives.tenant"]).fill("azure-only");
  await originals.getByRole("combobox").selectOption("s3");
  await expect(originals.getByLabel(english["ui.archives.expected_owner"])).toBeVisible();
  await expect(originals.getByLabel(english["ui.archives.aws_profile"])).toBeVisible();
  await expect(originals.getByLabel(english["ui.archives.aws_profile"])).toHaveValue("");
  await expect(originals.getByLabel(english["ui.archives.tenant"])).toHaveCount(0);
  await page.setViewportSize({ width: 650, height: 844 });
  await originals.scrollIntoViewIfNeeded();
  expect(await form.evaluate((node) => node.scrollWidth <= node.clientWidth + 1)).toBe(true);
  await page.screenshot({ path: info.outputPath("archive-setup-narrow.png") });
  await form.getByRole("button", { name: english["ui.common.cancel"] }).click();
  await expect(add).toBeFocused();
  expect((await archiveState(page)).drafts).toHaveLength(0);
});
