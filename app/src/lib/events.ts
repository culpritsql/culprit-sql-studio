import { useMemo, useSyncExternalStore } from "react";
import type { ChangeEvent } from "./report-events";
import type { CloudSignals } from "../gen/CloudSignals";
import type { EventKind } from "../gen/EventKind";
import type { EventLog } from "../gen/EventLog";
import type { EventsRequest } from "../gen/EventsRequest";
import { api, type ApiError } from "./api";
import { dateLocale } from "./format";
import { t, useLanguage } from "./i18n";
import { shownConnection } from "./store";
import { useResource, type ResourceState } from "./use-resource";

/** What each kind of change is called in a legend or a chip, read in the app's language each time it is shown. */
export const KIND_LABEL: Record<EventKind, string> = {
  get mark() {
    return t("ui.events.kind.mark");
  },
  get index() {
    return t("ui.events.kind.index");
  },
  get table() {
    return t("ui.events.kind.table");
  },
  get code() {
    return t("ui.events.kind.code");
  },
  get setting() {
    return t("ui.events.kind.setting");
  },
  get version() {
    return t("ui.events.kind.version");
  },
  get restart() {
    return t("ui.events.kind.restart");
  },
  get "stats-reset"() {
    return t("ui.events.kind.stats_reset");
  },
  get statistics() {
    return t("ui.events.kind.statistics");
  },
  get replication() { return t("ui.events.kind.replication"); },
  get "job-execution"() { return t("ui.events.kind.job_execution"); },
  get "native-event"() { return t("ui.events.kind.native_event"); },
  get "not-compared"() { return t("ui.events.kind.not_compared"); },
  get throttle() {
    return t("ui.events.kind.throttle");
  },
};

const CLOCKS = {
  clock: { hour: "numeric", minute: "2-digit" },
  dayClock: { weekday: "short", hour: "numeric", minute: "2-digit" },
  dateClock: { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" },
} satisfies Record<string, Intl.DateTimeFormatOptions>;
const clocks = new Map<string, Intl.DateTimeFormat>();

/** A moment as `kind` writes it, in the app's language (one formatter per language and kind). */
function clock(kind: keyof typeof CLOCKS, at: number): string {
  const locale = dateLocale();
  const key = `${kind} ${locale}`;
  let format = clocks.get(key);
  if (!format) {
    format = new Intl.DateTimeFormat(locale, CLOCKS[kind]);
    clocks.set(key, format);
  }
  return format.format(at);
}

/** "Tue 14:05" within the week, "Oct 3, 14:05" before. */
export function stamp(at: number): string {
  return clock(Date.now() - at < 6 * 86_400_000 ? "dayClock" : "dateClock", at);
}

/** When an event happened, in local time and as exactly as its source knows. */
export function eventTime(e: ChangeEvent): string {
  const at = Date.parse(e.at);
  if (e.after) return t("ui.events.between_scans", { from: stamp(Date.parse(e.after)), to: clock("clock", at) });
  if (e.until) return `${stamp(at)}–${clock("clock", Date.parse(e.until))}`;
  return stamp(at);
}

/** Earliest and latest moment it may have happened (or the episode's span), in ms. */
export function eventSpan(e: ChangeEvent): { from: number; to: number } {
  const at = Date.parse(e.at);
  return { from: e.after ? Date.parse(e.after) : at, to: e.until ? Date.parse(e.until) : at };
}

// Marks change from several places (the chart, the palette, What changed); anything showing events refetches.
let version = 0;
const listeners = new Set<() => void>();
export function eventsChanged(): void {
  version += 1;
  listeners.forEach((l) => l());
}
export function useEventsVersion(): number {
  return useSyncExternalStore(
    (l) => {
      listeners.add(l);
      return () => listeners.delete(l);
    },
    () => version,
    () => version,
  );
}

export function eventsRequest(fields: Partial<EventsRequest> = {}): EventsRequest {
  return { start: null, end: null, hours: null, cloud: null, refresh: false, ...fields };
}

type EventRange = { connection: string; start: string; end: string };

export function eventRange(connection: string | null, from: number, to: number): EventRange | null {
  if (!connection || !Number.isFinite(from) || !Number.isFinite(to) || from >= to) return null;
  const minute = 60_000;
  return {
    connection,
    start: new Date(Math.floor(from / minute) * minute).toISOString(),
    end: new Date(Math.ceil(to / minute) * minute).toISOString(),
  };
}

async function eventLog(range: EventRange, cloud: boolean, signal: AbortSignal) {
  const { connection, start, end } = range;
  const target = shownConnection(connection);
  return (await api(signal)).events(target, eventsRequest({ start, end, cloud }));
}

/** Show fast local results while cloud metrics load. Preserve those results alongside
 * an error if only the expanded read fails. */
export function eventResults(local: ResourceState<EventLog>, full: ResourceState<EventLog>) {
  if (full.status === "ready") return { log: full.value, error: null };
  return {
    log: local.status === "ready" ? local.value : null,
    error: full.status === "error" ? full.error : local.status === "error" ? local.error : null,
  };
}

export function useEvents(connection: string | null, from: number, to: number, snapshot: string) {
  const language = useLanguage();
  const revision = useEventsVersion();
  const range = eventRange(connection, from, to);
  const start = range?.start;
  const end = range?.end;
  const request = useMemo(() => connection && start && end ? { connection, start, end, language, revision, snapshot } : null,
    [connection, start, end, language, revision, snapshot]);
  const local = useResource(request, (key, signal) => eventLog(key, false, signal));
  const settled = local.status === "ready" || local.status === "error";
  const full = useResource(settled ? request : null, (key, signal) => eventLog(key, true, signal));
  return { ...eventResults(local, full), retry: local.reload };
}

export type CloudState = { status: "loading" } | { status: "ready"; signals: CloudSignals } | { status: "none" } | { status: "error"; error: ApiError };

/** What the cloud measured over the last `hours`; `none` when the connection isn't a cloud database. */
export function useCloud(connection: string, hours: number, refresh: number): CloudState {
  const language = useLanguage();
  const request = useMemo(() => ({ connection, hours, refresh, language }), [connection, hours, refresh, language]);
  const cloud = useResource(request, async (key, signal) => {
    const target = shownConnection(key.connection);
    return (await api(signal)).cloud(target, eventsRequest({ hours: key.hours, refresh: key.refresh > 0 }));
  });
  switch (cloud.status) {
    case "ready": return { status: "ready", signals: cloud.value };
    case "error": return cloud.error.code === "unsupported" ? { status: "none" } : cloud;
    case "idle":
    case "loading": return { status: "loading" };
  }
}
