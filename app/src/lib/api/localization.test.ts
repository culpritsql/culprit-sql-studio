import { expect, test } from "bun:test";
import type { Invoke } from "../owned-requests";
import { desktopLocalization, LanguageApplications } from "./localization";

test("the desktop setter forwards the language and consumes the availability reply", async () => {
  const calls: unknown[] = [];
  const localization = desktopLocalization((async (command, args) => {
    calls.push({ command, args });
    return true;
  }) as Invoke);

  expect(await localization.setLanguage("fr")).toBeUndefined();
  expect(calls).toEqual([{ command: "set_language", args: { code: "fr" } }]);
});

test("a backend refusal is visible and later language and read requests can still complete", async () => {
  const refused = desktopLocalization((async () => false) as Invoke);
  await expect(refused.setLanguage("zz")).rejects.toThrow();
  const queue = new LanguageApplications(async (code) => {
    if (code === "fr") throw new Error("transport");
    if (code === "zz") await refused.setLanguage(code);
  });
  await queue.choose("es");
  for (const code of ["fr", "zz"]) {
    await expect(queue.choose(code)).rejects.toThrow();
    await Promise.all([queue.ready(), queue.ready()]);
    expect(queue.confirmed).toBe("es");
  }
  await queue.choose("de");
  expect(queue.confirmed).toBe("de");
});

test("reads wait through rapid choices and retired reads stay retired", async () => {
  const calls: string[] = [];
  let release!: () => void;
  const first = new Promise<void>((resolve) => { release = resolve; });
  const queue = new LanguageApplications(async (code) => {
    calls.push(code);
    if (code === "es") await first;
  });
  const slow = queue.choose("es");
  const waiting = queue.ready().then(() => queue.confirmed);
  const controller = new AbortController();
  const retired = queue.ready(controller.signal);
  const newest = queue.choose("fr");
  await Promise.resolve();
  expect(calls).toEqual(["es"]);
  controller.abort();
  release();
  await expect(retired).rejects.toHaveProperty("name", "AbortError");
  await Promise.all([slow, newest]);
  expect(await waiting).toBe("fr");
  expect(calls).toEqual(["es", "fr"]);
});
