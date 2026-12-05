import { expect, test } from "bun:test";
import type { Invoke } from "../owned-requests";
import { desktopLocalization } from "./localization";

test("the desktop setter forwards the language and consumes the availability reply", async () => {
  const calls: unknown[] = [];
  const localization = desktopLocalization((async (command, args) => {
    calls.push({ command, args });
    return true;
  }) as Invoke);

  expect(await localization.setLanguage("fr")).toBeUndefined();
  expect(calls).toEqual([{ command: "set_language", args: { code: "fr" } }]);
});
