import { expect, test } from "bun:test";
import { LanguageApplications } from "./api/localization";
import { type Catalog, LanguageCatalogs } from "./language-catalogs";

function catalog(name: string): Catalog {
  return { _meta: { name, english_name: name, plural: "en", decimal: ".", group: "," }, greeting: name };
}

function choices() {
  const events: { code: string; remember: boolean }[] = [];
  const languages = new LanguageCatalogs(catalog("English"), (code, remember) => events.push({ code, remember }));
  return { languages, events };
}

test("listing languages loads no messages and repeated choices share one load", async () => {
  const { languages, events } = choices();
  const french = catalog("French");
  let reads = 0;
  languages.register({ fr: { meta: french._meta, load: async () => { reads++; return french; } } });
  expect(languages.languages().map((entry) => entry.code)).toEqual(["en", "fr"]);
  expect(reads).toBe(0);
  await Promise.all([languages.choose("fr"), languages.choose("fr", false)]);
  expect(events).toEqual([{ code: "fr", remember: false }]);
  expect(languages.catalog).toBe(french);
  await languages.choose("en");
  await languages.choose("fr");
  expect(reads).toBe(1);
});

test("reselecting the displayed language retires a slow success or failure", async () => {
  for (const fails of [false, true]) {
    const { languages, events } = choices();
    const pending = Promise.withResolvers<Catalog>();
    const french = catalog("French");
    languages.register({ fr: { meta: french._meta, load: () => pending.promise } });
    const slow = languages.choose("fr");
    await languages.choose("en");
    if (fails) pending.reject(new Error("offline"));
    else pending.resolve(french);
    await slow;
    expect(languages.code).toBe("en");
    expect(events).toEqual([]);
  }
});

test("a failed catalog keeps the displayed language and leaves a retry available", async () => {
  const { languages, events } = choices();
  const german = catalog("German");
  let offline = true;
  languages.register({ de: { meta: german._meta, load: async () => {
    if (offline) throw new Error("offline");
    return german;
  } } });
  await expect(languages.choose("de")).rejects.toThrow("offline");
  expect(languages.code).toBe("en");
  expect(events).toEqual([]);
  offline = false;
  await languages.choose("de");
  expect(events).toEqual([{ code: "de", remember: true }]);
});

test("a host refusal restores the confirmed catalog without cancelling a newer choice", async () => {
  const { languages, events } = choices();
  const pending = Promise.withResolvers<Catalog>();
  const french = catalog("French");
  languages.register({ de: catalog("German"), fr: { meta: french._meta, load: () => pending.promise } });
  await languages.choose("de");
  const latest = languages.choose("fr");
  languages.restore("en");
  expect(languages.code).toBe("en");
  pending.resolve(french);
  await latest;
  expect(languages.catalog).toBe(french);
  expect(events.map((event) => event.code)).toEqual(["de", "en", "fr"]);
});

test("a read follows the newest catalog and its host application even if the earlier load never returns", async () => {
  const german = Promise.withResolvers<Catalog>();
  const french = Promise.withResolvers<Catalog>();
  const applied = Promise.withResolvers<void>();
  const submitted: string[] = [];
  const languages: LanguageCatalogs = new LanguageCatalogs(catalog("English"), (code) => { void host.choose(code); });
  const host = new LanguageApplications(async (code) => {
    submitted.push(code);
    await applied.promise;
  }, () => languages.pending);
  languages.register({
    de: { meta: catalog("German")._meta, load: () => german.promise },
    fr: { meta: catalog("French")._meta, load: () => french.promise },
  });
  const slow = languages.choose("de");
  const waiting = host.ready().then(() => host.confirmed);
  const controller = new AbortController();
  const retired = host.ready(controller.signal);
  controller.abort();
  await expect(retired).rejects.toHaveProperty("name", "AbortError");

  const latest = languages.choose("fr");
  french.resolve(catalog("French"));
  await latest;
  applied.resolve();
  expect(await waiting).toBe("fr");
  german.resolve(catalog("German"));
  await slow;
  expect(submitted).toEqual(["fr"]);
});
