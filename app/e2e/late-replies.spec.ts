import { expect, test, type Page } from "@playwright/test";
import { changeLanguageUnderDialog, openConnection, waitForReport } from "./demo";

type Method = "changes" | "deadlocks" | "drift" | "lintSql";
declare global {
  interface Window { reads: number; settleFirstRead: (fail: boolean) => Promise<unknown> }
}

/** Keep the first call to `method` waiting until the test settles it. Later calls answer as usual. */
async function holdFirstRead(page: Page, method: Method) {
  await page.evaluate(async ({ path, storePath, method }) => {
    const { api } = await import(path) as typeof import("../src/lib/api");
    const { getState } = await import(storePath) as typeof import("../src/lib/store");
    const { report } = getState();
    const client = await api() as unknown as Record<Method, (...args: unknown[]) => Promise<unknown>>;
    // The demo has no linter, so its answer borrows a finding from the report.
    client.lintSql = async () => report.status === "ready" ? report.report.findings.slice(0, 1) : [];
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
  }, { path: "/src/lib/api.ts", storePath: "/src/lib/store.ts", method });
}

/** Views that stay open while the language changes, so their second read replaces the first in place. */
const views: { method: Method; open: (page: Page) => Promise<void>; answer: string }[] = [
  {
    method: "drift", answer: ".drift-report",
    open: async (page) => {
      await page.keyboard.press("5");
      await page.getByTitle(/^Compare with another connection/).click();
    },
  },
  {
    method: "changes", answer: ".wc-group .wc-row",
    open: (page) => page.evaluate(async (path) => {
      const { openChanges } = await import(path) as typeof import("../src/lib/navigation");
      openChanges();
    }, "/src/lib/navigation.ts"),
  },
  {
    method: "deadlocks", answer: ".dl-item[data-id]",
    open: (page) => page.evaluate(async (path) => {
      const { openDeadlockGraphs } = await import(path) as typeof import("../src/lib/navigation");
      openDeadlockGraphs();
    }, "/src/lib/navigation.ts"),
  },
  {
    method: "lintSql", answer: ".editor-lint-row",
    open: (page) => page.evaluate(async (path) => {
      const { openEditor } = await import(path) as typeof import("../src/lib/navigation");
      openEditor({ kind: "draft", sql: "DROP TABLE sales.orders;" });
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
