import { remember, rememberedChoice } from "./prefs";

const TAB_KEY = "culprit.live.tab";
export const DEADLOCK_GRAPHS_TAB = "deadlock-graphs";
export type LiveTab = "sessions" | typeof DEADLOCK_GRAPHS_TAB;

export function rememberedLiveTab(): LiveTab {
  return rememberedChoice<LiveTab>(TAB_KEY, "sessions", ["sessions", DEADLOCK_GRAPHS_TAB]);
}

export function rememberLiveTab(tab: LiveTab): void {
  remember(TAB_KEY, tab);
}
