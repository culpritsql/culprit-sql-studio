import type { TimelineSource } from "../gen/TimelineSource";
import { key, t } from "./i18n";
import { historyIntervals, planIntervals, slowLogIntervals } from "./providers";

const messages = {
  ...planIntervals,
  scans: { time: key("ui.trends.between_scans"), runs: key("ui.trends.runs_from_scans"), changes: key("ui.what_changed.source_scans") },
  ...slowLogIntervals,
  "native-intervals": { time: key("ui.trends.native_intervals"), runs: key("ui.trends.runs_from_native_intervals"), changes: key("ui.what_changed.source_native_intervals") },
  ...historyIntervals,
} satisfies Record<TimelineSource, { time: string | undefined; runs: string; changes: string; namedPlans?: boolean }>;

export function namesPlans(source: TimelineSource): boolean {
  const entry = messages[source];
  return "namedPlans" in entry && entry.namedPlans;
}

export function timeSourceNote(source: TimelineSource, scanCount: number): string | undefined {
  const message = messages[source].time;
  return message && t(message, { count: String(scanCount) });
}

export function runsSourceNote(source: TimelineSource): string {
  return t(messages[source].runs);
}

export function changesSourceNote(source: TimelineSource): string {
  return t(messages[source].changes);
}
