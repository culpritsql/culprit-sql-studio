import { expect, test } from "bun:test";
import { desktopConnections } from "../../lib/api/connections";
import { requestPasswordPrompt } from "./ConnectionCard";

test("desktopConnections invokes validate_password_target before set_password", async () => {
  const calls: Array<{ cmd: string; args?: Record<string, unknown> }> = [];
  const client = desktopConnections(async (cmd, args) => {
    calls.push({ cmd, args });
    return undefined as never;
  });
  await client.validatePasswordTarget("shop");
  expect(calls).toEqual([{ cmd: "validate_password_target", args: { name: "shop" } }]);
});

test("requestPasswordPrompt validates the target before opening the password input", async () => {
  const validated: string[] = [];
  const refused = await requestPasswordPrompt("pg-entra", {
    validatePasswordTarget: async (name) => {
      validated.push(name);
      throw { code: "invalid_input", message: "Connection does not use password auth", hint: null };
    },
  });
  expect(validated).toEqual(["pg-entra"]);
  expect(refused).toEqual({ ok: false, error: "Connection does not use password auth" });

  const allowed = await requestPasswordPrompt("pg-pw", {
    validatePasswordTarget: async (name) => {
      validated.push(name);
    },
  });
  expect(validated).toEqual(["pg-entra", "pg-pw"]);
  expect(allowed).toEqual({ ok: true });
});
