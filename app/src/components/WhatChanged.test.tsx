import { expect, test } from "bun:test";
import type { PeriodStats } from "../gen/PeriodStats";
import type { QueryChange } from "../gen/QueryChange";
import type { Changes } from "../lib/report-events";
import { t } from "../lib/i18n";
import { partial } from "../test/fixtures";
import { sentence } from "./WhatChanged";

test("a side that had no runs reads as none, and a side without a count as unknown", () => {
  const changes = partial<Changes>({ source: "scans" });
  const said = (baseline: Partial<PeriodStats> | null) =>
    sentence(partial<QueryChange>({ status: "low-sample", baseline, recent: { executions: 3 } }), changes);
  expect(said(null)).toBe(t("ui.what_changed.sentence.low_sample", { before: "0", after: "3" }));
  expect(said({ executions: 2 })).toBe(t("ui.what_changed.sentence.low_sample", { before: "2", after: "3" }));
  expect(said({ executions: null })).toBe(t("ui.what_changed.sentence.low_sample", { before: "—", after: "3" }));
});
