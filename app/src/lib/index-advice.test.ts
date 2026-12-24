import { expect, test } from "bun:test";
import type { IndexCandidate } from "../gen/IndexCandidate";
import type { IndexCleanup } from "../gen/IndexCleanup";
import { partial } from "../test/fixtures";
import { bytes, percent } from "./format";
import { t } from "./i18n";
import { addedWorth, freedSize, tablesShape } from "./index-advice";

const totals = { needed_share: null, freed_bytes: null, freed_at_least: false };

test("the share for all suggested indexes is the backend's total, not a sum of the rows", () => {
  const candidates = [partial<IndexCandidate>({ db_time_share: 0.4 }), partial<IndexCandidate>({ db_time_share: 0.4 })];
  expect(addedWorth({ unjudged: [], candidates, totals: { ...totals, needed_share: 0.4 } })).toBe(t("ui.index_advisor.tile.needed_by", { share: percent(0.4) }));
  expect(addedWorth({ unjudged: [], candidates, totals })).toBe(t("ui.index_advisor.tile.from_plans"));
  expect(addedWorth({ unjudged: [], candidates: [], totals })).toBe(t("ui.index_advisor.tile.nothing_missing"));
});

test("an index without a known size makes the freed space a minimum", () => {
  const cleanups = [partial<IndexCleanup>({ size_bytes: 4096 }), partial<IndexCleanup>({ size_bytes: null })];
  const size = bytes(4096);
  expect(freedSize({ unjudged: [], cleanups, totals: { ...totals, freed_bytes: 4096 } })).toBe(t("ui.index_advisor.tile.frees", { size }));
  expect(freedSize({ unjudged: [], cleanups, totals: { ...totals, freed_bytes: 4096, freed_at_least: true } })).toBe(t("ui.index_advisor.tile.frees_at_least", { size }));
  expect(freedSize({ unjudged: [], cleanups, totals: { ...totals, freed_at_least: true } })).toBe(t("ui.index_advisor.tile.size_unknown"));
  expect(freedSize({ unjudged: [], cleanups: [], totals })).toBe(t("ui.index_advisor.tile.nothing_idle"));
});

test("a list that nobody could judge isn't called fine", () => {
  const why = "Too little to go on.";
  const unjudged = (["candidates", "cleanups", "tables"] as const).map((list) => ({ list, gap: "definitions" as const, why }));
  expect(addedWorth({ candidates: [], totals, unjudged })).toBe(why);
  expect(freedSize({ cleanups: [], totals, unjudged })).toBe(why);
  expect(tablesShape({ tables: [], unjudged })).toBe(why);
  expect(tablesShape({ tables: [], unjudged: unjudged.slice(0, 2) })).toBe(t("ui.index_advisor.tile.all_in_shape"));
});
