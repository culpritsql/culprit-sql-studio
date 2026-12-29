import { expect, test, type Locator, type Page } from "@playwright/test";
import { openConnection } from "./demo";

async function openPane(page: Page, name: "Schema" | "Editor") {
  await openConnection(page, "pg-demo");
  await page.getByRole("navigation").getByRole("button", { name: new RegExp(`^${name}`) }).click();
  const handle = page.locator(name === "Schema" ? ".schema-resizer" : ".editor-splitter");
  await expect(handle).toBeAttached();
  return handle;
}

async function startDrag(page: Page, handle: Locator, dx: number, dy: number) {
  const { x, y } = await handle.evaluate(async (node) => {
    // The last drag may still be moving the handle.
    await Promise.allSettled(document.getAnimations().filter((one) => one instanceof CSSTransition).map((one) => one.finished));
    node.addEventListener("pointerdown", (event) => {
      node.dataset.pointer = String((event as PointerEvent).pointerId);
    }, { once: true });
    const box = node.getBoundingClientRect();
    return { x: box.x + box.width / 2, y: box.y + box.height / 2 };
  });
  await page.mouse.move(x, y);
  await page.mouse.down();
  await expect(handle).toHaveAttribute("data-resizing", "true");
  await page.mouse.move(x + dx, y + dy, { steps: 3 });
}

for (const pane of ["Schema", "Editor"] as const) {
  test(`${pane} applies completed resizes and discards cancelled and abandoned previews`, async ({ page }) => {
    const handle = await openPane(page, pane);
    const schema = pane === "Schema";
    const drag = () => startDrag(page, handle, schema ? 60 : 0, schema ? 0 : 55);
    const key = schema ? "culprit.schema.listWidth" : "culprit.editor.split";
    const stored = () => page.evaluate((key) => localStorage.getItem(key), key);
    const size = () => handle.getAttribute("aria-valuenow");
    const initial = await size();
    expect(initial).toBeTruthy();
    await drag();
    await expect.poll(size).not.toBe(initial);
    await handle.evaluate((node) => {
      const pointerId = Number(node.dataset.pointer);
      node.dispatchEvent(new PointerEvent("pointercancel", { pointerId, bubbles: true }));
    });
    await page.mouse.up();
    await expect.poll(size).toBe(initial);
    expect(await stored()).toBeNull();

    await drag();
    await page.mouse.up();
    await expect.poll(size).not.toBe(initial);
    const committed = await size();
    const saved = await stored();
    expect(saved).toBeTruthy();
    expect(schema ? Number(saved) : Math.round(100 * Number(saved))).toBe(Number(committed));

    await drag();
    await expect.poll(size).not.toBe(committed);
    await page.getByRole("navigation").getByRole("button", { name: /^Dashboard/ }).focus();
    await page.keyboard.press("Enter");
    await expect(handle).not.toBeAttached();
    await page.mouse.up();
    expect(await stored()).toBe(saved);
    expect(await page.evaluate(() => getComputedStyle(document.body).cursor)).not.toBe("col-resize");
  });
}

test("schema resizing follows the reading direction and a comparison owns its own shortcuts", async ({ page }) => {
  const handle = await openPane(page, "Schema");
  await handle.focus();
  await page.keyboard.press("Home");
  await expect(handle).toHaveAttribute("aria-valuenow", "220");
  await page.keyboard.press("ArrowRight");
  await expect(handle).toHaveAttribute("aria-valuenow", "230");
  await page.locator(".schema").evaluate((root) => root.setAttribute("dir", "rtl"));
  await page.keyboard.press("ArrowLeft");
  await expect(handle).toHaveAttribute("aria-valuenow", "240");
  await page.keyboard.press("End");
  await expect(handle).toHaveAttribute("aria-valuenow", "460");
  await page.getByRole("button", { name: /^Compare with another connection/ }).click();
  await expect(handle).not.toBeAttached();
  await page.keyboard.press("a");
  await page.locator(".drift").getByRole("button", { name: "Schema", exact: true }).click();
  await expect(handle).toHaveAttribute("aria-valuenow", "460");
  await expect(page.locator(".tl-row.on")).toHaveCount(1);
  await expect(page.locator(".ia")).toHaveCount(0);
});
