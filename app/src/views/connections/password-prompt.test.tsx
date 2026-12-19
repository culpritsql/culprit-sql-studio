import { expect, test } from "bun:test";
import { desktopConnections } from "../../lib/api/connections";
import type { SavedConnectionTarget } from "../../lib/saved-target";
import { requestPasswordPrompt } from "./ConnectionCard";

test("desktopConnections invokes validate_password_target before set_password", async () => {
  const calls: Array<{ cmd: string; args?: Record<string, unknown> }> = [];
  const client = desktopConnections(async (cmd, args) => {
    calls.push({ cmd, args });
    return undefined as never;
  });
  const target = { name: "shop", preference_scope: "first" };
  const connection = { ...target, host: "private.example" };
  await client.validatePasswordTarget(connection);
  await client.setPassword(connection, "fixture");
  expect(calls).toEqual([
    { cmd: "validate_password_target", args: { target } },
    { cmd: "set_password", args: { target, password: "fixture" } },
  ]);
});

test("requestPasswordPrompt validates the target before opening the password input", async () => {
  const validated: SavedConnectionTarget[] = [];
  const entra = { name: "pg-entra", preference_scope: "first" };
  const password = { name: "pg-pw", preference_scope: "second" };
  const refused = await requestPasswordPrompt(entra, {
    validatePasswordTarget: async (target) => {
      validated.push(target);
      throw { code: "invalid_input", message: "Connection does not use password auth", hint: null };
    },
  });
  expect(validated).toEqual([entra]);
  expect(refused).toEqual({ ok: false, error: "Connection does not use password auth" });

  const allowed = await requestPasswordPrompt(password, {
    validatePasswordTarget: async (target) => {
      validated.push(target);
    },
  });
  expect(validated).toEqual([entra, password]);
  expect(allowed).toEqual({ ok: true });
});
