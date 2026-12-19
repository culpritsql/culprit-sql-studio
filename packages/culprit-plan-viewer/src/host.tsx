import { createContext, useContext, useMemo, useSyncExternalStore, type ReactNode } from "react";
import { DEFAULT_LOCALE, type ViewerLocaleMeta } from "./defaults.js";
import { numberFormats, timeFormats } from "./format.js";
import { englishMessage, translatedElements, type MessageArgs, type Translate } from "./messages.js";
import { planPresentation } from "./plan.js";

export type PlanViewerI18nAdapter = {
  t: Translate;
  locale: () => ViewerLocaleMeta;
  language: () => string;
  subscribe: (listener: () => void) => () => void;
};

export type PlanViewerClipboardHandler = (text: string, message?: string) => Promise<boolean> | boolean | void;

export type PlanViewerHostConfig = {
  i18n?: PlanViewerI18nAdapter | null;
  clipboard?: PlanViewerClipboardHandler | null;
};

// The legacy single-host API is also the fallback for a tree without a provider.
const fallback: PlanViewerHostConfig = {};

export function bindPlanViewerI18n(adapter: PlanViewerI18nAdapter | null): void {
  fallback.i18n = adapter;
}

export function bindPlanViewerClipboard(handler: PlanViewerClipboardHandler | null): void {
  fallback.clipboard = handler;
}

async function copy(handler: PlanViewerHostConfig["clipboard"], text: string, message?: string): Promise<boolean> {
  if (handler) return (await handler(text, message)) !== false;
  try {
    const clipboard = globalThis.navigator?.clipboard;
    if (!clipboard) return false;
    await clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function viewerFor(host: PlanViewerHostConfig, language?: string) {
  const t: Translate = (key, args = {}) => host.i18n ? host.i18n.t(key, args) : englishMessage(key, args);
  const numbers = numberFormats(t, () => host.i18n?.locale() ?? DEFAULT_LOCALE);
  return {
    t,
    tx: (key: string, args: MessageArgs, elements: Record<string, ReactNode>) => translatedElements(t, key, args, elements),
    copyAndTell: (text: string, message?: string) => copy(host.clipboard, text, message),
    ...numbers,
    ...timeFormats(t, numbers.digits, () => language ?? host.i18n?.language() ?? "en"),
    ...planPresentation(t),
  };
}

export type Viewer = ReturnType<typeof viewerFor>;

// Non-React package helpers have no tree. They continue to read the current single-host binding.
export const defaultViewer = viewerFor(fallback);
export const { comparisonCost, findingNoShareReason, noShareReason, planKindLabel, planShares, predicateLabel, sharesNote } = defaultViewer;

type Scope = { host: PlanViewerHostConfig; viewer: Viewer };
const PlanViewerHostContext = createContext<Scope | null>(null);
const noSubscription = () => () => {};
const english = () => "en";

/** Only the provider subscribes to its host. Standalone components subscribe to the global fallback. */
function useServices({ i18n, clipboard }: PlanViewerHostConfig, inherited?: Viewer): Viewer {
  const adapter = inherited ? null : i18n;
  const snapshot = adapter?.language ?? english;
  const language = useSyncExternalStore(adapter?.subscribe ?? noSubscription, snapshot, snapshot);
  return useMemo(() => inherited ?? viewerFor({ i18n, clipboard }, language), [inherited, i18n, clipboard, language]);
}

export function PlanViewerHostProvider({
  i18n,
  clipboard,
  children,
}: PlanViewerHostConfig & { children: ReactNode }): ReactNode {
  const parent = usePlanViewerHost();
  const host = {
    i18n: i18n === undefined ? parent.i18n : i18n,
    clipboard: clipboard === undefined ? parent.clipboard : clipboard,
  };
  const viewer = useServices(host);
  const scope = useMemo(() => ({ host, viewer }), [host.i18n, host.clipboard, viewer]);
  return <PlanViewerHostContext.Provider value={scope}>{children}</PlanViewerHostContext.Provider>;
}

export function usePlanViewerHost(): PlanViewerHostConfig {
  const scope = useContext(PlanViewerHostContext);
  const { i18n = null, clipboard = null } = scope?.host ?? fallback;
  return { i18n, clipboard };
}

export function useViewer(): Viewer {
  const scope = useContext(PlanViewerHostContext);
  return useServices(fallback, scope?.viewer);
}
