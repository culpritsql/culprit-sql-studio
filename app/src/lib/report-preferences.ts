import type { ConnectionInfo } from "../gen/ConnectionInfo";
import type { NativeIdentity } from "../gen/NativeIdentity";
import { populationKey } from "./report-selection";
import { savedTargetKey, type SavedTarget } from "./saved-target";

/** The workload windows the picker offers, in minutes: an hour, 6 hours, 24 hours, 7 days and 30 days. */
export const WINDOW_OPTIONS = [60, 360, 1440, 10080, 43200] as const;
export type WindowMinutes = (typeof WINDOW_OPTIONS)[number];
export const DEFAULT_WINDOW: WindowMinutes = 10080;

// Older preferences identified a reusable alias. Only a verified target can start a scan.
const LAST_KEY = "culprit.last.v2";

export function rememberLast(owner: SavedTarget): void {
  if (!owner.preference_scope) return;
  try {
    localStorage.setItem(LAST_KEY, savedTargetKey(owner));
  } catch {}
}

export function lastConnection(connections: readonly ConnectionInfo[]): ConnectionInfo | undefined {
  try {
    const key = localStorage.getItem(LAST_KEY);
    return connections.find((row) => row.preference_scope && savedTargetKey(row) === key);
  } catch {
    return undefined;
  }
}

function reportPrefix(owner: SavedTarget): string {
  return `culprit.report.v2.${savedTargetKey(owner)}.`;
}

function windowKey(owner: SavedTarget, population: NativeIdentity | null): string {
  return `${reportPrefix(owner)}window.${populationKey(population)}`;
}

function populationPreferenceKey(owner: SavedTarget): string {
  return `${reportPrefix(owner)}population`;
}

export function rememberedWindow(owner: SavedTarget, population: NativeIdentity | null): WindowMinutes {
  if (!owner.preference_scope) return DEFAULT_WINDOW;
  try {
    const v = Number(localStorage.getItem(windowKey(owner, population)));
    return (WINDOW_OPTIONS as readonly number[]).includes(v) ? (v as WindowMinutes) : DEFAULT_WINDOW;
  } catch {
    return DEFAULT_WINDOW;
  }
}

export function rememberedPopulation(owner: SavedTarget): NativeIdentity | null {
  if (!owner.preference_scope) return null;
  try {
    const value: unknown = JSON.parse(localStorage.getItem(populationPreferenceKey(owner)) ?? "null");
    if (typeof value !== "object" || value === null || !("id" in value) || typeof value.id !== "string"
      || !("qualifiers" in value) || typeof value.qualifiers !== "object" || value.qualifiers === null
      || Array.isArray(value.qualifiers) || !Object.values(value.qualifiers).every((entry) => typeof entry === "string")) return null;
    return { id: value.id, qualifiers: value.qualifiers as Record<string, string> };
  } catch { return null; }
}

export function rememberReportView(owner: SavedTarget, population: NativeIdentity | null, minutes: WindowMinutes): void {
  if (!owner.preference_scope) return;
  try {
    localStorage.setItem(windowKey(owner, population), String(minutes));
    localStorage.setItem(populationPreferenceKey(owner), JSON.stringify(population));
  } catch {}
}

export function forgetReportPreferences(owner: SavedTarget): void {
  if (!owner.preference_scope) return;
  try {
    if (localStorage.getItem(LAST_KEY) === savedTargetKey(owner)) localStorage.removeItem(LAST_KEY);
    const prefix = reportPrefix(owner);
    for (let i = localStorage.length - 1; i >= 0; i--) {
      const key = localStorage.key(i);
      if (key?.startsWith(prefix)) localStorage.removeItem(key);
    }
  } catch {}
}
