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

async function copy(handler: PlanViewerHostConfig["clipboard"], text: string, message?: string): Promise<boolean> {
  try {
    if (handler) return (await handler(text, message)) !== false;
    const clipboard = globalThis.navigator?.clipboard;
    if (!clipboard) return false;
    await clipboard.writeText(text);
    return true;
  } catch {
    return false;
  }
}

function viewerFor({ i18n, clipboard }: PlanViewerHostConfig, language: string) {
  const t: Translate = (key, args = {}) => i18n ? i18n.t(key, args) : englishMessage(key, args);
  const numbers = numberFormats(t, () => i18n?.locale() ?? DEFAULT_LOCALE);
  return Object.freeze({
    t,
    tx: (key: string, args: MessageArgs, elements: Record<string, ReactNode>) => translatedElements(t, key, args, elements),
    copyAndTell: (text: string, message?: string) => copy(clipboard, text, message),
    ...numbers,
    ...timeFormats(t, numbers.digits, () => language),
    ...planPresentation(t),
  });
}

export type Viewer = ReturnType<typeof viewerFor>;

const english = () => "en";
const noSubscription = () => () => {};
type Host = Readonly<Required<PlanViewerHostConfig>>;
type Scope = { host: Host; viewer: Viewer };

const browserHost: Host = Object.freeze({ i18n: null, clipboard: null });
export const defaultViewer = viewerFor(browserHost, english());
export const { comparisonCost, findingNoShareReason, noShareReason, planKindLabel, planShares, predicateLabel, sharesNote } = defaultViewer;

const PlanViewerHostContext = createContext<Scope>({ host: browserHost, viewer: defaultViewer });

export function PlanViewerHostProvider(props: PlanViewerHostConfig & { children: ReactNode }): ReactNode {
  const parent = usePlanViewerHost();
  const { i18n = parent.i18n, clipboard = parent.clipboard, children } = props;
  const snapshot = i18n?.language ?? english;
  // An inherited adapter already publishes language changes through the parent context.
  const subscribe = i18n === parent.i18n ? noSubscription : i18n?.subscribe ?? noSubscription;
  const language = useSyncExternalStore(subscribe, snapshot, snapshot);
  const scope = useMemo(() => {
    const host = Object.freeze({ i18n, clipboard });
    return { host, viewer: viewerFor(host, language) };
  }, [i18n, clipboard, language]);
  return <PlanViewerHostContext.Provider value={scope}>{children}</PlanViewerHostContext.Provider>;
}

export function usePlanViewerHost(): Host {
  return useContext(PlanViewerHostContext).host;
}

export function useViewer(): Viewer {
  return useContext(PlanViewerHostContext).viewer;
}
