import { expect, test } from "bun:test";
import type { IndexCandidate } from "../gen/IndexCandidate";
import type { IndexCleanup } from "../gen/IndexCleanup";
import { partial } from "../test/fixtures";
import { bytes, percent } from "./format";
import { t } from "./i18n";
import { addedWorth, freedSize } from "./index-advice";

const totals = { needed_share: null, freed_bytes: null, freed_at_least: false };

test("the share for all suggested indexes is the backend's total, not a sum of the rows", () => {
  const candidates = [partial<IndexCandidate>({ db_time_share: 0.4 }), partial<IndexCandidate>({ db_time_share: 0.4 })];
  expect(addedWorth({ candidates, totals: { ...totals, needed_share: 0.4 } })).toBe(t("ui.index_advisor.tile.needed_by", { share: percent(0.4) }));
  expect(addedWorth({ candidates, totals })).toBe(t("ui.index_advisor.tile.from_plans"));
  expect(addedWorth({ candidates: [], totals })).toBe(t("ui.index_advisor.tile.nothing_missing"));
});

test("an index without a known size makes the freed space a minimum", () => {
  const cleanups = [partial<IndexCleanup>({ size_bytes: 4096 }), partial<IndexCleanup>({ size_bytes: null })];
  const size = bytes(4096);
  expect(freedSize({ cleanups, totals: { ...totals, freed_bytes: 4096 } })).toBe(t("ui.index_advisor.tile.frees", { size }));
  expect(freedSize({ cleanups, totals: { ...totals, freed_bytes: 4096, freed_at_least: true } })).toBe(t("ui.index_advisor.tile.frees_at_least", { size }));
  expect(freedSize({ cleanups, totals: { ...totals, freed_at_least: true } })).toBe(t("ui.index_advisor.tile.size_unknown"));
  expect(freedSize({ cleanups: [], totals })).toBe(t("ui.index_advisor.tile.nothing_idle"));
});
