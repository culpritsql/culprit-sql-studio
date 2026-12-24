import { expect, test } from "@playwright/test";
import { openConnection, openSettings, section, waitForReport } from "./demo";

test("leaving a loading view keeps the next screen active when the module arrives", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  const release = Promise.withResolvers<void>();
  const live = "/src/views/Live.tsx";
  await page.route((url) => url.pathname === live, async (route) => {
    await release.promise;
    await route.continue();
  });
  const dashboard = page.locator(".dash .dash-pulse");
  try {
    await page.keyboard.press("4");
    await expect(page.getByRole("status", { name: "Live" })).toBeVisible();
    await page.keyboard.press("1");
    await expect(dashboard).toBeVisible();
  } finally {
    release.resolve();
  }
  await page.evaluate(async (path) => { await import(path); }, live);
  await expect(section(page)).toHaveText("Dashboard");
  await expect(dashboard).toBeVisible();
  await expect(page.locator(".live-view")).toHaveCount(0);
});

test("a failed view download leaves the report and navigation usable", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await page.route("**/src/views/Queries.tsx*", (route) => route.abort(), { times: 1 });
  await page.keyboard.press("3");
  const unavailable = page.locator(".view").getByRole("alert");
  await expect(unavailable).toContainText("Culprit couldn’t load this view.");
  await unavailable.getByRole("button", { name: "Try again" }).click();
  await expect(page.locator(".queries-table")).toBeVisible();
  await page.keyboard.press("1");
  await expect(page.locator(".dash .dash-pulse")).toBeVisible();
  await expect(unavailable).toHaveCount(0);
});

test("Number keys move between a connection's sections, and type as text inside the editor", async ({ page }) => {
  await openConnection(page, "pg-demo");
  for (const [key, title] of [["2", "Findings"], ["3", "Queries"], ["5", "Schema"], ["1", "Dashboard"], ["6", "Editor"]] as const) {
    await page.keyboard.press(key);
    await expect(section(page)).toHaveText(title);
  }
  // Once the editor has focus, a digit is SQL, not a shortcut.
  await expect(page.locator(".cm-content")).toBeFocused();
  await page.keyboard.press("End");
  await page.keyboard.type(" 2");
  await expect(section(page)).toHaveText("Editor");
  await expect(page.locator(".cm-content")).toContainText(" 2");
});

test("⌘K searches sections and actions; Enter opens the choice and Escape closes it", async ({ page }) => {
  await openConnection(page, "pg-demo");
  const palette = page.getByRole("dialog", { name: "Command palette" });

  await page.keyboard.press("ControlOrMeta+k");
  await expect(palette).toBeVisible();
  const search = palette.getByRole("combobox");
  await expect(search).toBeFocused();
  await search.fill("schema");
  await expect(palette.getByRole("option", { selected: true })).toContainText("Schema");
  await page.keyboard.press("Enter");
  await expect(palette).toBeHidden();
  await expect(section(page)).toHaveText("Schema");

  await page.keyboard.press("ControlOrMeta+k");
  await expect(palette).toBeVisible();
  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();
  await expect(section(page)).toHaveText("Schema");
});

test("Escape closes only the active palette, picker or report panel", async ({ page }) => {
  await openConnection(page, "mssql-demo");
  await waitForReport(page);
  await page.keyboard.press("5");
  const advisor = page.getByRole("option", { name: /^Index advisor/ });
  await advisor.click();
  const items = page.locator(".ia-item");
  await expect(items.first()).toHaveClass(/\bfocus\b/);
  await page.keyboard.press("ArrowDown");
  await expect(items.nth(1)).toHaveClass(/\bfocus\b/);

  await page.keyboard.press("ControlOrMeta+k");
  const palette = page.getByRole("dialog", { name: "Command palette" });
  await expect(palette.getByRole("combobox")).toBeFocused();
  await page.keyboard.press("Escape");
  await expect(palette).toBeHidden();
  await expect(advisor).toHaveAttribute("aria-selected", "true");

  const picker = page.locator(".topbar .menu-anchor:not(.population-picker) > .picker");
  await picker.click();
  const windowOptions = page.getByRole("listbox", { name: "Workload window" });
  await windowOptions.getByRole("option").first().focus();
  await page.keyboard.press("Escape");
  await expect(windowOptions).toBeHidden();
  await expect(picker).toBeFocused();
  await expect(advisor).toHaveAttribute("aria-selected", "true");
  await page.keyboard.press("Escape");
  await expect(advisor).toHaveAttribute("aria-selected", "false");

  await page.keyboard.press("2");
  await expect(section(page)).toHaveText("Findings");
  await page.keyboard.press("v");
  const changes = page.getByRole("heading", { name: "What changed", exact: true });
  await expect(changes).toBeVisible();
  // The comparison says once, in its own words, how much of the baseline its source covers.
  await expect(page.locator(".wc")).toContainText(/Query Store has data for \d+% of the baseline period/);
  await page.keyboard.press("Escape");
  await expect(changes).toBeHidden();
});

test("The theme applies at once and is remembered", async ({ page }) => {
  await page.goto("/");
  await openSettings(page);
  await page.getByRole("radio", { name: "Dark" }).check();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  await openSettings(page);
  await expect(page.getByRole("radio", { name: "Dark" })).toBeChecked();
});

test("Settings stays open for a click when the browser doesn't focus the clicked button", async ({ page }) => {
  await page.goto("/");
  await openSettings(page);
  // WebKit, the desktop app's engine, leaves a clicked button unfocused: focus falls from the control that had it to
  // nothing. Chromium is made to do the same before its own mousedown handling.
  await page.evaluate(() => document.addEventListener("mousedown", (event) => {
    if (!(event.target as Element).closest(".ui-popover-panel")) return;
    (document.activeElement as HTMLElement | null)?.blur();
  }, { capture: true }));
  const settings = page.getByRole("dialog", { name: "Settings" });
  await page.getByRole("radio", { name: "Light" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
  await expect(settings).toBeVisible();
  await page.getByRole("radio", { name: "Dark" }).click();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  // The clicked choice holds focus, so Escape closes the panel and returns to the gear.
  await page.keyboard.press("Escape");
  await expect(settings).toBeHidden();
});


test("Theme colors follow system and explicit choices with the original palettes", async ({ page }) => {
  await page.goto("/");
  await openSettings(page);
  for (const system of ["light", "dark"] as const) {
    await page.emulateMedia({ colorScheme: system });
    for (const choice of [
      { label: "Follow the system", theme: "system" },
      { label: "Light", theme: "light" },
      { label: "Dark", theme: "dark" },
    ] as const) {
      await page.getByRole("radio", { name: choice.label, exact: true }).check();
      const dark = choice.theme === "dark" || (choice.theme === "system" && system === "dark");
      if (choice.theme === "system") await expect(page.locator("html")).not.toHaveAttribute("data-theme");
      else await expect(page.locator("html")).toHaveAttribute("data-theme", choice.theme);
      await expect.poll(() => page.evaluate(() => {
        const root = getComputedStyle(document.documentElement);
        return {
          background: getComputedStyle(document.body).backgroundColor,
          colorScheme: root.colorScheme,
          mutedText: root.getPropertyValue("--text-3").trim(),
          codeComment: root.getPropertyValue("--code-comment").trim(),
          highText: root.getPropertyValue("--high-text").trim(),
          waitCpu: root.getPropertyValue("--wait-cpu").trim(),
          planTint: root.getPropertyValue("--tint-0").trim(),
        };
      })).toEqual(dark ? {
        background: "rgb(18, 18, 17)", colorScheme: "dark", mutedText: "#8f8c86", codeComment: "#8a8781", highText: "#f0676b", waitCpu: "#7aa3d6", planTint: "#1c2944",
      } : {
        background: "rgb(250, 250, 249)", colorScheme: "light", mutedText: "#6b6862", codeComment: "#726f68", highText: "#b4232b", waitCpu: "#4e79a7", planTint: "#e8effd",
      });
    }
  }
});

test("Query columns sort by keyboard and announce the active order", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await page.keyboard.press("3");
  const grid = page.locator("table.grid").first();
  const byTime = grid.getByRole("columnheader", { name: "DB time", exact: true });
  const byRuns = grid.getByRole("columnheader", { name: "Runs", exact: true });
  await expect(byTime).toHaveAttribute("aria-sort", "descending");
  await byRuns.getByRole("button").press("Space");
  await expect(byRuns).toHaveAttribute("aria-sort", "descending");
  await expect(byTime).not.toHaveAttribute("aria-sort");
  await byTime.getByRole("button").press("Enter");
  await expect(byTime).toHaveAttribute("aria-sort", "descending");
  await expect(byRuns).not.toHaveAttribute("aria-sort");
});

test("The timeline mark dialog keeps focus and Cancel never submits its draft", async ({ page }) => {
  await openConnection(page, "pg-demo");
  const trigger = page.getByRole("button", { name: "Mark", exact: true });
  await trigger.click();
  const dialog = page.locator(".mark-pop");
  const text = dialog.getByRole("textbox", { name: "What happened" });
  await expect(text).toBeFocused();
  await text.fill("cancelled release");
  await text.press("Shift+Tab");
  await expect(dialog.getByRole("button", { name: "Mark", exact: true })).toBeFocused();
  await page.keyboard.press("Tab");
  await expect(text).toBeFocused();
  await dialog.getByRole("button", { name: "Cancel" }).press("Enter");
  await expect(dialog).toBeHidden();
  await expect(trigger).toBeFocused();
  await trigger.press("Enter");
  await expect(text).toHaveValue("cancelled release");
  await page.keyboard.press("Escape");
  await expect(trigger).toBeFocused();
});
