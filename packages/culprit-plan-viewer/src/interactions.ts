import type { KeyboardEvent } from "react";

const TAB_MOVES: Record<string, (at: number, last: number) => number> = {
  ArrowRight: (at, last) => (at === last ? 0 : at + 1),
  ArrowLeft: (at, last) => (at === 0 ? last : at - 1),
  Home: () => 0,
  End: (_, last) => last,
};

export function tabListKeys(e: KeyboardEvent<HTMLElement>): void {
  const tabs = [...e.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]:not(:disabled)')];
  const at = tabs.findIndex((tab) => tab.contains(document.activeElement));
  const move = TAB_MOVES[e.key];
  if (at < 0 || !move) return;
  e.preventDefault();
  e.stopPropagation();
  const next = tabs[move(at, tabs.length - 1)];
  next?.focus();
  next?.click();
}

export function rememberedChoice<T extends string>(key: string, fallback: T, allowed: readonly T[]): T {
  try {
    const val = globalThis.localStorage?.getItem(key) ?? null;
    return val !== null && (allowed as readonly string[]).includes(val) ? (val as T) : fallback;
  } catch {
    return fallback;
  }
}

export function remember(key: string, value: string | null): void {
  try {
    if (value === null) globalThis.localStorage?.removeItem(key);
    else globalThis.localStorage?.setItem(key, value);
  } catch {}
}
