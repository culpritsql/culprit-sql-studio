import { useSyncExternalStore } from "react";
import { bindPlanViewerI18n } from "@culpritsql/plan-viewer";
import english from "../../../locales/en.json" with { type: "json" };
import { type Args, formatMessage } from "./message-format";
import { type Catalog, type CatalogSource, type Language, LanguageCatalogs, type LanguageMeta } from "./language-catalogs";

export type { Catalog, CatalogSource, Language, LanguageMeta } from "./language-catalogs";

const KEY = "culprit.language";
const ENGLISH = english as unknown as Catalog;
const listeners = new Set<() => void>();
const pendingListeners = new Set<() => void>();
const catalogs = new LanguageCatalogs(ENGLISH, (code, remember) => {
  if (remember) {
    try {
      localStorage.setItem(KEY, code);
    } catch {
      // Remembering is a convenience. The choice still applies now.
    }
  }
  for (const listener of listeners) listener();
}, () => { for (const listener of pendingListeners) listener(); });

export function registerCatalogs(found: Record<string, CatalogSource>): Promise<void> {
  const available = catalogs.register(found);
  return catalogs.choose(chosen(available), false);
}

export function pendingLanguage(): Promise<void> | undefined { return catalogs.pending; }
export function languages(): Language[] { return catalogs.languages(); }
export function language(): string { return catalogs.code; }
export function locale(): LanguageMeta { return catalogs.catalog._meta; }
export function setLanguage(code: string): Promise<void> { return catalogs.choose(code); }
export function restoreLanguage(code: string): void { catalogs.restore(code); }

/**
 * The message `key` in the app's language, with `args` in it. A key the language hasn't translated reads in English;
 * one English doesn't have either reads as the key itself, so a missing message shows rather than vanishing.
 */
export function t(key: string, args: Args = {}): string {
  const catalog = catalogs.catalog;
  const own = catalog[key];
  const message = typeof own === "string" ? own : ENGLISH[key];
  if (typeof message !== "string") return key;
  const meta = typeof own === "string" ? catalog._meta : ENGLISH._meta;
  const rendered = formatMessage(message, args, meta);
  return typeof own !== "string" && catalog._meta.direction === "rtl" ? `\u2066${rendered}\u2069` : rendered;
}

/** A message key handed on to be said later with t(): marked so the catalog test sees it used. */
export function key<K extends string>(k: K): K {
  return k;
}

/** The app's language, re-rendering the component when it changes. */
export function useLanguage(): string {
  return useSyncExternalStore(subscribe, language, language);
}

function subscribePending(listener: () => void): () => void {
  pendingListeners.add(listener);
  return () => pendingListeners.delete(listener);
}

function pendingCode(): string | undefined { return catalogs.pendingCode; }

/** Show the pending choice so the user can reselect the active language while messages load. */
export function useLanguageChoice() {
  const active = useLanguage();
  const pending = useSyncExternalStore(subscribePending, pendingCode, pendingCode);
  return { active, selected: pending ?? active };
}

/** Be told when the language changes (to re-render, or tell the desktop app). */
export function subscribe(listener: () => void): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/** Match an exact BCP 47 tag, a language-script/region fallback (`zh-CN` -> `zh-Hans`, `pt` -> `pt-BR`), or a base tag. */
export function matchCatalogTag(tag: string, available: ReadonlySet<string>): string | undefined {
  if (available.has(tag)) return tag;
  const lower = tag.toLowerCase();
  if ((lower === "zh" || lower.startsWith("zh-hans") || lower === "zh-cn" || lower === "zh-sg") && available.has("zh-Hans")) {
    return "zh-Hans";
  }
  if ((lower === "pt" || lower.startsWith("pt-")) && available.has("pt-BR")) {
    return "pt-BR";
  }
  const base = tag.split("-")[0]!;
  if (available.has(base)) return base;
  return undefined;
}

/** The remembered choice, else the system's language when the app has it, else English. */
function chosen(available: ReadonlySet<string>): string {
  try {
    const saved = localStorage.getItem(KEY);
    if (saved && available.has(saved)) return saved;
  } catch {
    // No storage: fall through to the system's language.
  }
  const system = typeof navigator === "undefined" ? [] : (navigator.languages ?? [navigator.language]);
  for (const tag of system.filter((tag): tag is string => typeof tag === "string" && tag.length > 0)) {
    const matched = matchCatalogTag(tag, available);
    if (matched) return matched;
  }
  return "en";
}

bindPlanViewerI18n({ t, locale, language, subscribe });
