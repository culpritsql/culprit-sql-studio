import { expect, test } from "bun:test";
import type { Finding } from "../gen/Finding";
import { partial } from "../test/fixtures";
import { ago } from "./format";
import { t } from "./i18n";
import { lastRan, stoppedRunning } from "./last-run";

test("a first scan is never called the last run", () => {
  const last_seen = "2026-10-10T08:00:00Z";
  const when = { ago: ago(last_seen) };
  const first = partial<Finding>({ last_seen, facts: { last_seen_by_first_scan: true } });
  const seen = partial<Finding>({ last_seen, facts: {} });
  expect(lastRan(first)).toBe(t("ui.overview.not_run_since_first_scan", when));
  expect(stoppedRunning(first).when).toBe(t("ui.finding_detail.not_run_since_first_scan", when));
  expect(lastRan(seen)).toBe(t("ui.overview.last_ran", when));
  expect(stoppedRunning(seen).when).toBe(t("ui.finding_detail.last_ran", when));
  expect(stoppedRunning(partial<Finding>({ last_seen: null, facts: {} })).when).toBe(t("ui.finding_detail.stopped"));
});
