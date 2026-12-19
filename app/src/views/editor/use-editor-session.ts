import type { Extension } from "@codemirror/state";
import { useCallback, useLayoutEffect, useRef, useState } from "react";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import { EditorTabStorage, MAX_EDITOR_TABS, newEditorTab, tabTitle, type EditorTab, type EditorTabs } from "../../lib/editor-tabs";
import { t } from "../../lib/i18n";
import { connectionTarget } from "../../lib/navigation";
import { savedTargetKey } from "../../lib/saved-target";
import { getState, toast } from "../../lib/store";
import { placeholder } from "./hooks";
import { useTabViews } from "./tab-views";
import { useEditorRuns } from "./use-editor-runs";

function selected({ tabs, active }: EditorTabs): EditorTab {
  return tabs.find((tab) => tab.id === active) ?? tabs[0]!;
}

/** Closing a background tab preserves the selection. Closing the last one leaves a fresh document. */
export function withoutTab(current: EditorTabs, id: string): EditorTabs {
  const index = current.tabs.findIndex((tab) => tab.id === id);
  if (index < 0) return current;
  const tabs = current.tabs.filter((tab) => tab.id !== id);
  if (tabs.length === 0) tabs.push(newEditorTab());
  const active = current.active === id ? tabs[Math.max(0, index - 1)]!.id : current.active;
  return { tabs, active };
}

/** The workspace is mounted by alias and target. An old action cannot write through a reused alias. */
export function ownsEditor(connection: ConnectionInfo): boolean {
  const state = getState();
  const target = connectionTarget(state);
  return state.view === "editor" && target?.name === connection.name && savedTargetKey(target) === savedTargetKey(connection);
}

/** Keep the tab strip, persisted drafts and CodeMirror selection in step, including open-and-run in one action. */
export function useEditorSession(connection: ConnectionInfo, language: () => Extension, keys: Extension) {
  const [storage] = useState(() => new EditorTabStorage(connection, placeholder()));
  const [tabs, setTabs] = useState(storage.initial);
  const [persistenceError, setPersistenceError] = useState(storage.error);
  const [offerRecovery, setOfferRecovery] = useState(storage.hasLegacyTabs);
  const mounted = useRef(false);
  useLayoutEffect(() => {
    mounted.current = true;
    return () => { mounted.current = false; };
  }, []);
  const current = useRef(tabs);
  const read = useCallback(() => current.current, []);
  const currentTab = () => selected(read());
  const owns = () => mounted.current && ownsEditor(connection);

  const views = useTabViews({
    language, keys, initial: currentTab, rebuild: connection.engine,
    onEdit: (sql) => {
      const { active } = read();
      updateTabs((tab) => tab.id === active ? { ...tab, sql } : tab);
    },
  });
  const runs = useEditorRuns(connection, tabs.active, read, views.target);

  function commit(next: EditorTabs) {
    if (!owns() || next === read()) return false;
    if (next.active !== read().active) runs.leaveTab();
    current.current = next;
    setTabs(next);
    setPersistenceError(storage.write(next));
    return true;
  }

  function updateTabs(edit: (tab: EditorTab) => EditorTab) {
    const before = read();
    const tabs = before.tabs.map(edit);
    if (tabs.some((tab, index) => tab !== before.tabs[index])) commit({ ...before, tabs });
  }

  const linkSaved = (matches: (tab: Readonly<EditorTab>) => boolean, name: string | null) => {
    updateTabs((tab) => matches(tab) ? { ...tab, saved: name, title: name ?? tab.title } : tab);
  };

  const activate = (id: string) => {
    const before = read();
    if (!before.tabs.some((tab) => tab.id === id)) return false;
    if (!commit({ ...before, active: id })) return false;
    views.show(currentTab());
    return true;
  };

  const create = (sql = "", saved: string | null = null) => {
    const before = read();
    if (before.tabs.length >= MAX_EDITOR_TABS) {
      toast(t("ui.editor.tabs_full", { count: MAX_EDITOR_TABS }));
      return false;
    }
    const tab = newEditorTab(sql, saved ?? tabTitle(sql, before.tabs.length + 1), saved);
    if (!commit({ tabs: [...before.tabs, tab], active: tab.id })) return false;
    views.show(tab);
    return true;
  };

  const forget = (id: string) => {
    runs.retire(id);
    views.forget(id);
  };

  const close = (id: string) => {
    const before = read();
    if (!commit(withoutTab(before, id))) return;
    forget(id);
    if (before.active === id) views.show(currentTab(), before.tabs.length > 1);
  };

  const cycle = (delta: number) => {
    const { tabs, active } = read();
    const index = tabs.findIndex((tab) => tab.id === active);
    activate(tabs[(index + delta + tabs.length) % tabs.length]!.id);
  };

  const recover = () => {
    if (!owns()) return;
    const before = read();
    const restored = storage.recover(before);
    if (typeof restored === "string") return toast(restored);
    if (!commit(restored)) return;
    if (!restored.tabs.some((tab) => tab.id === before.active)) forget(before.active);
    views.show(currentTab());
    setOfferRecovery(false);
  };

  const openDraft = (sql: string) => {
    const wanted = sql.trim();
    const open = wanted && read().tabs.find((tab) => views.textOf(tab).trim() === wanted);
    if (open) activate(open.id);
    else create(sql);
  };

  return {
    tabs: tabs.tabs, active: selected(tabs), currentTab, views, runs, persistenceError, offerRecovery,
    activate, create, close, cycle, recover, openDraft, linkSaved,
    dismissRecovery: () => setOfferRecovery(false),
  };
}

export type EditorSession = ReturnType<typeof useEditorSession>;
