import { type Page, expect, test } from "@playwright/test";
import { openConnection, section } from "./demo";

async function openEditor(page: Page) {
  await openConnection(page, "pg-demo");
  await page.keyboard.press("6");
  await expect(section(page)).toHaveText("Editor");
  await expect(page.locator(".cm-content")).toBeFocused();
}

async function replaceSql(page: Page, sql: string) {
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.type(sql);
}

test("⌘↵ runs the query and its rows show in a grid", async ({ page }) => {
  await openEditor(page);
  await replaceSql(page, "SELECT * FROM public.customers LIMIT 5");
  await page.keyboard.press("ControlOrMeta+Enter");

  const grid = page.getByRole("grid", { name: "Query results" });
  await expect(grid).toBeVisible();
  await expect(grid.getByRole("columnheader", { name: "email" })).toBeVisible();
  // A header row and the five asked for.
  await expect(grid.getByRole("row")).toHaveCount(6);
  await expect(page.getByText("5 rows (first 5; more exist)")).toBeVisible();
});

test("A query the connection can't answer says so in place of rows, where a screen reader hears it", async ({ page }) => {
  await openEditor(page);
  await replaceSql(page, "SELECT * FROM public.no_such_table");
  await page.keyboard.press("ControlOrMeta+Enter");
  // The browser demo answers only reads of its own tables: anything else is "not available here", not a failure.
  await expect(page.getByRole("main").getByRole("status")).toBeVisible();
  await expect(page.getByRole("grid", { name: "Query results" })).toHaveCount(0);
});

test("Tabs open and close from the keyboard, and keep their SQL across a reload", async ({ page }) => {
  await openEditor(page);
  await replaceSql(page, "SELECT 1 AS kept");
  const tabs = page.getByRole("tab");

  await page.keyboard.press("ControlOrMeta+t");
  await expect(tabs).toHaveText(["Query 1", "Query 2"]);
  await expect(page.getByRole("tab", { name: "Query 2" })).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("ControlOrMeta+Shift+w");
  await expect(tabs).toHaveText(["Query 1"]);
  await expect(page.locator(".cm-content")).toContainText("SELECT 1 AS kept");

  await page.reload();
  await page.getByRole("complementary").getByRole("button", { name: "Editor 6", exact: true }).click();
  await expect(section(page)).toHaveText("Editor");
  await expect(page.locator(".cm-content")).toContainText("SELECT 1 AS kept");
});

test("Each tab keeps its own text and undo history while another is shown", async ({ page }) => {
  await openEditor(page);
  await replaceSql(page, "SELECT 1 AS first");
  await page.keyboard.press("ControlOrMeta+t");
  await replaceSql(page, "SELECT 2 AS second");
  // A language change reconfigures completions in hidden tabs too. It must keep their undo history.
  await page.locator(".language-select").selectOption("fr");
  await page.locator(".language-select").selectOption("en");
  await page.getByRole("tab", { name: "Query 1" }).click();
  await expect(page.getByRole("tab", { name: "Query 1" })).toHaveAttribute("aria-selected", "true");
  await expect(page.locator(".cm-content")).toContainText("SELECT 1 AS first");
  // The kept state is the tab's own: undo there takes back that tab's typing, not the other tab's.
  await page.locator(".cm-content").click();
  await page.keyboard.press("ControlOrMeta+z");
  await expect(page.locator(".cm-content")).not.toContainText("SELECT 1 AS first");
  await page.getByRole("tab", { name: "Query 2" }).click();
  await expect(page.locator(".cm-content")).toContainText("SELECT 2 AS second");
});

test("the desktop editor action retires the previous query and retries only the selected draft", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await page.evaluate(async () => {
    const apiPath = "/src/lib/api.ts";
    const editorPath = "/src/lib/api/editor.ts";
    const { api } = await import(apiPath) as typeof import("../src/lib/api");
    const { desktopEditor } = await import(editorPath) as typeof import("../src/lib/api/editor");
    const client = await api();
    const seen: unknown[] = [];
    const desktop = desktopEditor(async <T>(command: string, args?: Record<string, unknown>) => {
      if (command !== "prepare_captured_query" || args?.engine !== "postgres") throw new Error("Unexpected adapter request");
      seen.push(args.text);
      if (seen.length === 1) {
        document.body.dataset.draft = "started";
        await new Promise<void>((resolve) => window.addEventListener("release-draft", () => resolve(), { once: true }));
        document.body.dataset.draft = "retired";
      } else if (seen.length === 2) {
        throw { message: "Draft unavailable", code: "internal", hint: null };
      }
      const current = args.text === seen[1] && args.text !== seen[0];
      const body = current ? "SELECT 2 AS current_draft" : "SELECT 1 AS stale_draft";
      return { body, parameters: null, substituted: false, placeholders: 0, can_open: true } as T;
    });
    client.prepareCapturedQuery = desktop.prepareCapturedQuery;
  });

  await page.keyboard.press("3");
  await expect(page.locator("body")).toHaveAttribute("data-draft", "started");
  await page.locator("tr.row:not(.selected) .col-query").first().click();
  const toolbar = page.locator(".query-detail .crumbs");
  await toolbar.getByTitle("Draft unavailable").click();
  const open = toolbar.getByRole("button", { name: "Open in editor" });
  await expect(open).toBeVisible();
  await page.evaluate(() => { window.dispatchEvent(new Event("release-draft")); });
  await expect(page.locator("body")).toHaveAttribute("data-draft", "retired");
  await open.click();
  await expect(section(page)).toHaveText("Editor");
  await expect(page.locator(".cm-content")).toContainText("SELECT 2 AS current_draft");
});
