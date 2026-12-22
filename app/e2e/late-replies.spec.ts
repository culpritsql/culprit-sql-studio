import { expect, test, type Page } from "@playwright/test";
import { changeLanguageUnderDialog, openConnection, waitForReport } from "./demo";

type Method = "changes";
declare global {
  interface Window { reads: number; settleFirstRead: (fail: boolean) => Promise<unknown> }
}

/** Keep the first call to `method` waiting until the test settles it. Later calls answer as usual. */
async function holdFirstRead(page: Page, method: Method) {
  await page.evaluate(async ({ path, method }) => {
    const { api } = await import(path) as typeof import("../src/lib/api");
    const client = await api() as unknown as Record<Method, (...args: unknown[]) => Promise<unknown>>;
    const answer = client[method];
    window.reads = 0;
    client[method] = (...args) => {
      window.reads += 1;
      if (window.reads > 1) return answer(...args);
      const first = Promise.withResolvers<unknown>();
      window.settleFirstRead = (fail) => {
        if (fail) first.reject(new Error("A late reply"));
        else first.resolve(answer(...args));
        return first.promise.catch(() => {});
      };
      return first.promise;
    };
  }, { path: "/src/lib/api.ts", method });
}

/** Views that stay open while the language changes, so their second read replaces the first in place. */
const views: { method: Method; open: (page: Page) => Promise<void>; answer: string }[] = [
  {
    method: "changes", answer: ".wc-group .wc-row",
    open: (page) => page.evaluate(async (path) => {
      const { openChanges } = await import(path) as typeof import("../src/lib/navigation");
      openChanges();
    }, "/src/lib/navigation.ts"),
  },
];

for (const { method, open, answer } of views) for (const fail of [false, true]) {
  test(`a late ${fail ? "failure" : "answer"} to an earlier ${method} read never replaces the newer one`, async ({ page }) => {
    await openConnection(page, "mssql-demo");
    await waitForReport(page);
    await holdFirstRead(page, method);
    await open(page);
    await expect.poll(() => page.evaluate(() => window.reads)).toBe(1);
    await changeLanguageUnderDialog(page, "fr");
    await expect(page.locator(answer).first()).toBeVisible();
    await page.evaluate(async (fail) => { await window.settleFirstRead(fail); }, fail);
    await page.waitForTimeout(100);
    await expect(page.locator(answer).first()).toBeVisible();
    await expect(page.getByText("A late reply")).toHaveCount(0);
  });
}
