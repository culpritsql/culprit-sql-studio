import { useMemo, useSyncExternalStore } from "react";
import type { CountedFrom } from "../gen/CountedFrom";
import type { Report } from "../gen/Report";
import type { Signal } from "../gen/Signal";
import type { WaitsReport } from "../gen/WaitsReport";
import type { WaitSample } from "./api/activity";
import { api, operationError, type ApiError } from "./api";
import { bytes, count, duration, percentValue } from "./format";
import { key, t, useLanguage } from "./i18n";
import { displayedConnection } from "./report-requests";
import { connectionDraftKey } from "./saved-target";
import { shownConnection, useStore } from "./store";
import { useResource, type ResourceState } from "./use-resource";

/** Where a report's database time went, by wait class, as the check that owns the classes explains it. */
export function useWaits({ snapshot: { connection, id: reportId } }: Report): ResourceState<WaitsReport | null> {
  const language = useLanguage();
  const request = useMemo(() => ({ connection, reportId, language }), [connection, reportId, language]);
  return useResource(request, async ({ connection, reportId }, signal) => {
    const target = shownConnection(connection);
    return (await api(signal)).waits(target, reportId);
  });
}

/** Each category's color, as a CSS variable so light and dark themes both work. */
export function waitColor(key: string): string {
  return `var(--wait-${key}, var(--wait-other))`;
}

/** A signal's value in words: "62%", "0.1/s", "1.2 GB", "14 s". */
export function signalValue(s: Signal): string {
  switch (s.unit) {
    case "percent":
      return percentValue(s.value);
    case "per-second":
      // Under one every ten seconds, a per-minute rate says more than "0.0/s".
      return s.value > 0 && s.value < 0.1 ? t("ui.waits.rate.per_minute", { value: count(s.value * 60) }) : t("ui.waits.rate.per_second", { value: count(s.value) });
    case "per-hour":
      return t("ui.waits.rate.per_hour", { value: count(s.value) });
    case "count":
      return count(s.value);
    case "bytes":
      return bytes(s.value);
    case "milliseconds":
      return duration(s.value);
    case "seconds":
      return duration(s.value * 1000);
  }
}

/** What a value covers if its source names no start, read in the app's language each time it is shown. */
const SIGNAL_SCOPE: Record<Signal["scope"], string> = {
  get now() {
    return t("ui.waits.scope.now");
  },
  get "since-startup"() {
    return t("common.signal_scope.cumulative");
  },
  get cumulative() {
    return t("common.signal_scope.cumulative");
  },
  get sampled() {
    return t("ui.waits.scope.sampled");
  },
  get "last-hour"() {
    return t("ui.waits.scope.last_hour");
  },
  get "query-history"() {
    return t("ui.waits.scope.query_history");
  },
  get window() {
    return t("ui.waits.scope.window");
  },
};

const COUNTED_SINCE: Record<CountedFrom["proof"], string> = {
  "server-start": key("support.since.restart"),
  "statistics-reset": key("support.since.reset"),
  "server-set-up": key("support.since.set_up"),
};

/** What a signal's value covers. A total says what it began with and how long ago that was, if its source knows it. */
export function signalCovers({ scope, counted_from }: Signal, takenAt: string): string {
  const span = counted_from ? Date.parse(takenAt) - Date.parse(counted_from.at) : NaN;
  return counted_from && span >= 0
    ? t("support.since.span", { since: t(COUNTED_SINCE[counted_from.proof]), span: duration(span) })
    : SIGNAL_SCOPE[scope];
}

/** Historical facts stay separate from observations of the scan's current state. */
export function isHistoricalSignalScope(scope: Signal["scope"]): boolean {
  switch (scope) {
    case "since-startup":
    case "cumulative":
    case "query-history":
      return true;
    case "now":
    case "sampled":
    case "last-hour":
    case "window":
      return false;
  }
}

// ── the "right now" sample keeps running while the panel is closed ────────────────────────────────

export type SampleState =
  | { status: "idle" }
  | { status: "running"; seconds: number; startedAt: number }
  | { status: "done"; sample: WaitSample }
  | { status: "error"; error: ApiError };

/** By the connection as shown: a sample never appears under a name that has moved to another server. */
const samples = new Map<string, SampleState>();
const listeners = new Set<() => void>();

function emit() {
  listeners.forEach((l) => l());
}

function subscribe(listener: () => void) {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

const IDLE: SampleState = { status: "idle" };

export function useSample(connection: string): SampleState {
  const key = useStore((state) => {
    const shown = displayedConnection(state, connection);
    return shown && connectionDraftKey(shown);
  });
  return useSyncExternalStore(subscribe, () => (key ? samples.get(key) : undefined) ?? IDLE);
}

export async function startSample(connection: string, seconds: number, present?: (failure: { error: ApiError; nativeDetail: string }) => void): Promise<void> {
  const target = shownConnection(connection);
  const key = connectionDraftKey(target);
  if (samples.get(key)?.status === "running") return;
  samples.set(key, { status: "running", seconds, startedAt: Date.now() });
  emit();
  try {
    const sample = await (await api()).waitSample(target, seconds, true);
    samples.set(key, { status: "done", sample });
  } catch (e) {
    const { error, nativeDetail } = operationError(e);
    samples.set(key, { status: "error", error });
    if (nativeDetail !== undefined) present?.({ error, nativeDetail });
  }
  emit();
}
