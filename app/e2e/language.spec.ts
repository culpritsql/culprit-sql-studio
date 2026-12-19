import { readFileSync, readdirSync } from "node:fs";
import { expect, test, type Page } from "@playwright/test";
import { chooseLanguage, openConnection, openSettings, waitForReport } from "./demo";
import type { IndexAdvice } from "../src/gen/IndexAdvice";
import type { ConnectionInfo } from "../src/gen/ConnectionInfo";
import type { Api } from "../src/lib/api";

type AdviceCacheProbeWindow = typeof window & { adviceRequests: string[] };
const pgAdvice = (JSON.parse(readFileSync(new URL("../../fixtures/index-advice.sample.json", import.meta.url), "utf8")) as Record<string, IndexAdvice>)["pg-demo"]!;
const localesUrl = new URL("../../locales/", import.meta.url);
const catalogCodes = readdirSync(localesUrl)
  .filter((f) => f.endsWith(".json"))
  .map((f) => f.replace(/\.json$/, ""));
const catalog = (code: string) => JSON.parse(readFileSync(new URL(`../../locales/${code}.json`, import.meta.url), "utf8")) as Record<string, unknown>;
const expectedOptionLabels = catalogCodes
  .map((code) => ({ code, name: String((catalog(code)._meta as Record<string, string>).name) }))
  .sort((a, b) => (a.code === "en" ? -1 : b.code === "en" ? 1 : a.name.localeCompare(b.name)))
  .map((entry) => entry.name);

test("The language picked in the sidebar is the page's, and stays across a reload", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await openSettings(page);
  const picker = page.getByRole("complementary").getByRole("combobox");
  await expect(picker).toHaveValue("en");
  await expect(picker.locator("option")).toHaveText(expectedOptionLabels);
  await chooseLanguage(page, "es");
  await expect(page.locator("html")).toHaveAttribute("lang", "es");
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("lang", "es");
  await openSettings(page);
  await expect(page.getByRole("complementary").getByRole("combobox")).toHaveValue("es");
});

test("An unavailable language leaves the current choice intact and can be retried", async ({ page }) => {
  let requests = 0;
  await page.route(
    (url) => url.pathname.endsWith("/locales/fr.json") && !url.searchParams.has("language-meta"),
    (route) => ++requests === 1 ? route.abort() : route.continue(),
  );
  await openConnection(page, "pg-demo");
  await openSettings(page);
  expect(requests).toBe(0);
  await chooseLanguage(page, "fr");
  await expect(page.locator(".toast")).toContainText(String(catalog("en")["ui.sidebar.language_unavailable"]));
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await chooseLanguage(page, "fr");
  await expect(page.locator("html")).toHaveAttribute("lang", "fr");
  expect(requests).toBe(2);
});

async function observeScanLanguage(page: Page, emptyCache = false) {
  await page.evaluate(async ({ path, emptyCache }) => {
    const client = await (await import(path) as typeof import("../src/lib/api")).api();
    if (emptyCache) client.latestReport = async () => null;
    const scan = client.scan;
    client.scan = async (...args) => {
      const language = (window as ProbeWindow).languageProbe?.backend ?? document.documentElement.lang;
      document.body.dataset.scans = (document.body.dataset.scans ?? "") + language;
      return scan(...args);
    };
  }, { path: "/src/lib/api.ts", emptyCache });
}

async function holdFrenchCatalog(page: Page) {
  const started = Promise.withResolvers<void>();
  const release = Promise.withResolvers<void>();
  await page.route((url) => url.pathname.endsWith("/locales/fr.json") && !url.searchParams.has("language-meta"), async (route) => {
    started.resolve();
    await release.promise;
    await route.continue();
  });
  return { started: started.promise, release: release.resolve };
}

test("A pending language can be cancelled in Settings without waiting for its download", async ({ page }) => {
  const catalog = await holdFrenchCatalog(page);
  await page.goto("/");
  await openSettings(page);
  const picker = page.locator(".language-select");
  try {
    await picker.selectOption("fr");
    await catalog.started;
    await expect(picker).toHaveValue("fr");
    await expect(page.locator("html")).toHaveAttribute("lang", "en");
    await picker.selectOption("en");
    await expect(picker).toHaveValue("en");
    await expect.poll(() => page.evaluate(async (path) => {
      const language = await import(path) as typeof import("../src/lib/i18n");
      return !language.pendingLanguage();
    }, "/src/lib/i18n.ts")).toBe(true);
  } finally {
    catalog.release();
  }
  await expect(page.locator("html")).toHaveAttribute("lang", "en");
  await expect(page.locator(".toast")).toHaveCount(0);
});

test("Opening a connection during a catalog load keeps its first scan", async ({ page }) => {
  const catalog = await holdFrenchCatalog(page);
  await page.goto("/");
  await openSettings(page);
  await observeScanLanguage(page, true);
  try {
    await chooseLanguage(page, "fr");
    await catalog.started;
    await page.getByRole("complementary").getByRole("button", { name: /^pg-demo / }).click();
    await expect(page.getByRole("heading", { level: 1 })).toHaveText("Dashboard");
  } finally {
    catalog.release();
  }
  await expect(page.locator("html")).toHaveAttribute("lang", "fr");
  await expect(page.locator("body")).toHaveAttribute("data-scans", "fr");
  await waitForReport(page);
});

// Every catalog the build found, each read as the app shows it: the sidebar's own words come from that file.
for (const code of catalogCodes.filter((c) => c !== "en")) {
  test(`The app reads in ${code} once it is picked`, async ({ page }) => {
    const words = catalog(code) as Record<string, string>;
    await openConnection(page, "pg-demo");
    await openSettings(page);
    await page.getByRole("complementary").getByRole("combobox").selectOption(code);
    const sidebar = page.getByRole("complementary");
    const startsWith = (text: string) => new RegExp(`^${text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}($|\\s)`);
    await expect(sidebar.getByRole("combobox", { name: words["ui.sidebar.language"] })).toBeVisible();
    await expect(sidebar.getByRole("button", { name: startsWith(words["ui.common.view.findings"]!) })).toBeVisible();
    await expect(sidebar.getByRole("button", { name: startsWith((catalog("en") as Record<string, string>)["ui.common.view.findings"]!) })).toHaveCount(0);
  });
}

test("Index advice follows language changes and is reused only while its report is open", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await page.evaluate(async ({ apiPath, languagePath, navigationPath, advice }) => {
    const requests: string[] = [];
    (window as AdviceCacheProbeWindow).adviceRequests = requests;
    const client = await (await import(apiPath!)).api() as { indexAdvice: (name: string, id: string) => Promise<IndexAdvice> };
    const { language } = await import(languagePath!);
    client.indexAdvice = async (name) => {
      const code = language() as string;
      requests.push(code);
      return { ...advice, connection: name, counters: `advice:${code}` };
    };
    (await import(navigationPath!) as typeof import("../src/lib/navigation")).openSchema({ kind: "advisor" });
  }, { apiPath: "/src/lib/api.ts", languagePath: "/src/lib/i18n.ts", navigationPath: "/src/lib/navigation.ts", advice: pgAdvice });
  await expect(page.locator(".ia")).toContainText("advice:en");
  const requests = () => page.evaluate(() => (window as AdviceCacheProbeWindow).adviceRequests);
  const tables = page.getByRole("listbox", { name: "Tables" });
  await tables.getByRole("option", { name: /^orders\b/ }).click();
  await expect(page.locator(".ia")).toHaveCount(0);
  await tables.getByRole("option", { name: /^Index advisor/ }).click();
  await expect(page.locator(".ia")).toContainText("advice:en");
  expect(await requests()).toEqual(["en"]);

  // A fresh read replaces the report even when its saved snapshot ID is unchanged.
  await page.evaluate(async (path) => (await import(path)).reread(), "/src/lib/store.ts");
  await expect.poll(requests).toEqual(["en", "en"]);
  await chooseLanguage(page, "fr");
  await expect(page.locator(".ia")).toContainText("advice:fr");
  await expect(page.locator(".ia")).not.toContainText("advice:en");
  await chooseLanguage(page, "en");
  await expect(page.locator(".ia")).toContainText("advice:en");
  expect((await requests()).at(-1)).toBe("en");
});

type LanguageProbe = {
  backend: string;
  requests: string[];
  pending: { code: string; finish: () => void; fail: () => void }[];
};
type ProbeWindow = typeof window & { languageProbe: LanguageProbe };

async function controlledAdvice(page: Page): Promise<void> {
  await openConnection(page, "pg-demo");
  await waitForReport(page);
  await page.evaluate(async ({ apiPath, navigationPath, advice }) => {
    const client = await (await import(apiPath!)).api() as Api;
    const probe: LanguageProbe = { backend: "en", requests: [], pending: [] };
    (window as ProbeWindow).languageProbe = probe;
    client.setLanguage = (code) => new Promise<void>((resolve, reject) => {
      const pending: LanguageProbe["pending"][number] = {
        code,
        finish: () => {
          probe.pending = probe.pending.filter((entry) => entry !== pending);
          probe.backend = code;
          resolve();
        },
        fail: () => {
          probe.pending = probe.pending.filter((entry) => entry !== pending);
          reject(new Error("Language application failed"));
        },
      };
      probe.pending.push(pending);
    });
    client.indexAdvice = async (name) => {
      const code = probe.backend;
      probe.requests.push(code);
      return { ...advice, connection: name, counters: `backend-advice:${code}` };
    };
    (await import(navigationPath!) as typeof import("../src/lib/navigation")).openSchema({ kind: "advisor" });
  }, { apiPath: "/src/lib/api.ts", navigationPath: "/src/lib/navigation.ts", advice: pgAdvice });
  await expect(page.locator(".ia")).toContainText("backend-advice:en");
}

async function settleLanguage(page: Page, code: string, fail = false): Promise<void> {
  await expect.poll(() => page.evaluate(() => (window as ProbeWindow).languageProbe.pending[0]?.code)).toBe(code);
  await page.evaluate(({ code, fail }) => {
    const pending = (window as ProbeWindow).languageProbe.pending.find((entry) => entry.code === code)!;
    if (fail) pending.fail();
    else pending.finish();
  }, { code, fail });
}

test("A language rollback cannot supersede a scan requested while the host was applying it", async ({ page }) => {
  await controlledAdvice(page);
  await observeScanLanguage(page);
  await chooseLanguage(page, "fr");
  await expect(page.locator("html")).toHaveAttribute("lang", "fr");
  await page.evaluate(async (path) => {
    const { scan } = await import(path) as typeof import("../src/lib/store");
    void scan("pg-demo");
  }, "/src/lib/store.ts");
  await settleLanguage(page, "fr", true);
  await settleLanguage(page, "en");
  await expect(page.locator("body")).toHaveAttribute("data-scans", "en");
  await waitForReport(page);
});

test("Advice waits for language application and skips superseded language choices", async ({ page }) => {
  await controlledAdvice(page);
  await chooseLanguage(page, "fr");
  await expect.poll(() => page.evaluate(() => (window as ProbeWindow).languageProbe.pending[0]?.code)).toBe("fr");
  await expect(page.locator(".ia")).toHaveAttribute("aria-busy", "true");
  expect(await page.evaluate(() => (window as ProbeWindow).languageProbe.requests)).toEqual(["en"]);
  await settleLanguage(page, "fr");
  await expect(page.locator(".ia")).toContainText("backend-advice:fr");

  await chooseLanguage(page, "de");
  await expect.poll(() => page.evaluate(() => (window as ProbeWindow).languageProbe.pending[0]?.code)).toBe("de");
  await chooseLanguage(page, "es");
  await settleLanguage(page, "de");
  await settleLanguage(page, "es");
  await expect(page.locator(".ia")).toContainText("backend-advice:es");

  await chooseLanguage(page, "en");
  await settleLanguage(page, "en");
  await expect(page.locator(".ia")).toContainText("backend-advice:en");
  const requests = await page.evaluate(() => (window as ProbeWindow).languageProbe.requests);
  expect(requests).not.toContain("de");
  expect(requests.at(-1)).toBe("en");
});

test("A failed language choice restores the last confirmed language and leaves reads and retries usable", async ({ page }) => {
  await controlledAdvice(page);
  await chooseLanguage(page, "de");
  await settleLanguage(page, "de");
  await expect(page.locator(".ia")).toContainText("backend-advice:de");
  await chooseLanguage(page, "fr");
  await expect(page.locator("html")).toHaveAttribute("lang", "fr");
  await settleLanguage(page, "fr", true);
  await expect(page.locator(".toast")).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", "de");
  await settleLanguage(page, "de");
  await expect(page.locator(".ia")).toContainText("backend-advice:de");
  const names = await page.evaluate(async (path) => {
    const client = await (await import(path) as typeof import("../src/lib/api")).api();
    return (await client.connections()).map((connection) => connection.name);
  }, "/src/lib/api.ts");
  expect(names).toContain("pg-demo");
  expect(await page.evaluate(() => (window as ProbeWindow).languageProbe.requests)).not.toContain("fr");
  await openSettings(page);
  await expect(page.locator(".language-select")).toHaveValue("de");
  await chooseLanguage(page, "fr");
  await settleLanguage(page, "fr");
  await expect(page.locator(".ia")).toContainText("backend-advice:fr");
});

test("Connection takeaways refresh when language changes with no report open", async ({ page }) => {
  await page.goto("/");
  await expect(page.locator(".conn-card").first()).toBeVisible();
  await page.evaluate(async ([apiPath, languagePath]) => {
    const client = await (await import(apiPath!)).api() as { connections: () => Promise<ConnectionInfo[]> };
    const { language } = await import(languagePath!);
    const original = client.connections;
    client.connections = async () => (await original()).map((connection) => ({
      ...connection,
      last_report: connection.last_report && {
        ...connection.last_report, no_workload: null, takeaway: `takeaway:${language()}`,
      },
    }));
  }, ["/src/lib/api.ts", "/src/lib/i18n.ts"]);
  await chooseLanguage(page, "fr");
  await expect(page.locator(".conn-summary").first()).toHaveText("takeaway:fr");
  await chooseLanguage(page, "en");
  await expect(page.locator(".conn-summary").first()).toHaveText("takeaway:en");
});

test("Workload source labels refresh with the report without displaying its counter identity", async ({ page }) => {
  await openConnection(page, "pg-demo");
  await page.evaluate(async ([apiPath, languagePath]) => {
    const client = await (await import(apiPath!)).api() as Pick<Api, "latestReport">;
    const { language } = await import(languagePath!);
    const original = client.latestReport;
    client.latestReport = async (target, windowMinutes, population) => {
      if (population === undefined) throw new Error("The exact default/group selector must be explicit");
      const report = await original(target, windowMinutes, population);
      if (report && windowMinutes !== null && report.snapshot.scan_request?.window_minutes !== windowMinutes) {
        throw new Error("A language reread changed the requested report window");
      }
      return report && {
        ...report,
        snapshot: {
          ...report.snapshot,
          workload: report.snapshot.workload && { ...report.snapshot.workload, source: "fixed-counter-source", source_label: { text: `source:${language()}` } },
        },
      };
    };
  }, ["/src/lib/api.ts", "/src/lib/i18n.ts"]);
  await page.keyboard.press("3");
  for (const code of ["fr", "de", "en"]) {
    await chooseLanguage(page, code);
    await expect(page.getByRole("main")).toContainText(`source:${code}`);
    await expect(page.getByRole("main")).not.toContainText("fixed-counter-source");
  }
});

test("A catalog selects RTL layout while SQL keeps its reading direction", async ({ page }) => {
  await openConnection(page, "pg-demo");
  const rtl = JSON.parse(readFileSync(new URL("../../locales/.tests/rtl.json", import.meta.url), "utf8"));
  await page.evaluate(async ({ path, catalog }) => {
    (await import(path)).registerCatalogs({ ar: catalog });
  }, { path: "/src/lib/i18n.ts", catalog: rtl });
  await chooseLanguage(page, "ar");
  await expect(page.locator("html")).toHaveAttribute("dir", "rtl");
  await expect(page.locator("html")).toHaveAttribute("lang", "ar");
  const sidebar = await page.locator(".sidebar").boundingBox();
  const content = await page.getByRole("main").boundingBox();
  expect(sidebar!.x).toBeGreaterThan(content!.x);
  const editorLabel = await page.evaluate(async (path) => (await import(path)).t("ui.common.view.editor"), "/src/lib/i18n.ts");
  await page.locator(".sidebar").getByRole("button", { name: editorLabel, exact: true }).click();
  await expect(page.locator(".cm-content")).toHaveAttribute("dir", "ltr");
  await page.locator(".cm-content").click();
  await page.keyboard.press("ControlOrMeta+a");
  await page.keyboard.type("SELECT 'العربية' AS language;");
  await expect(page.locator(".cm-content")).toContainText("SELECT 'العربية' AS language;");
  await test.info().attach("rtl-editor", { body: await page.screenshot(), contentType: "image/png" });
  await chooseLanguage(page, "en");
  await expect(page.locator("html")).toHaveAttribute("dir", "ltr");
});
