import { expect, test } from "bun:test";
import type { Catalog } from "../gen/Catalog";
import { EditorCatalog } from "./editor-catalog";
import { LatestRequest } from "./requests";

const catalog = (name: string): Catalog => ({ databases: [name], tables: [], truncated: false });

test("late catalog results cannot overwrite a recreated target and a rename keeps the correct completion", async () => {
  const cache = new EditorCatalog();
  const requests = new LatestRequest();
  const a = { name: "shop", preference_scope: "a" };
  const b = { name: "shop", preference_scope: "b" };
  let reply!: (result: Catalog) => void;
  const pending = new Promise<Catalog>((resolve) => { reply = resolve; });
  let calls = 0;
  const original = cache.refresh(a, Promise.resolve({ catalog: () => { calls++; return pending; } }), requests.start());
  await Promise.resolve();
  expect(calls).toBe(1);
  requests.invalidate();
  const next = await cache.refresh(b, Promise.resolve({ catalog: async () => catalog("new") }), requests.start());
  reply(catalog("old"));
  expect(await original).toBeNull();
  expect(cache.forTarget(a.preference_scope)).toBeNull();
  const renamed = { ...b, name: "orders" };
  expect(cache.forTarget(renamed.preference_scope)).toEqual(next);
  expect(next?.databases).toEqual(["new"]);
  const retired = cache.refresh(a, Promise.resolve({ catalog: async () => { calls++; return catalog("late"); } }), requests.start());
  requests.invalidate();
  expect(await retired).toBeNull();
  expect(calls).toBe(1);
  expect(cache.forTarget("")).toBeNull();
});
