import { useEffect, useEffectEvent, useState } from "react";
import type { ConnectionInfo } from "../../gen/ConnectionInfo";
import type { SavedQuery } from "../../gen/SavedQuery";
import { api, errorMessage } from "../../lib/api";
import type { EditorTab } from "../../lib/editor-tabs";
import { t } from "../../lib/i18n";
import { takeEditorRequest } from "../../lib/navigation";
import { type EditorRequest, getState, loadSaved, toast, useStore } from "../../lib/store";
import { placeholder } from "./hooks";
import type { EditorSession } from "./use-editor-session";

type NameDraft = { tab: string; name: string };

export function namingFor(tab: EditorTab, draft: NameDraft | null): string | null {
  return draft?.tab === tab.id ? draft.name : null;
}

/** A replaced effect, including a Strict Mode probe, must leave a one-use run for the surviving editor. */
export function scheduleEditorRequest(request: EditorRequest, connection: ConnectionInfo, open: () => void) {
  let retired = false;
  queueMicrotask(() => {
    if (!retired && takeEditorRequest(request, connection)) open();
  });
  return () => { retired = true; };
}

/** Saved-query links belong to drafts. Opening a saved query can also request one run of its saved SQL. */
export function useEditorLibrary(connection: ConnectionInfo, session: EditorSession) {
  const saved = useStore((state) => state.saved);
  const incoming = useStore((state) => state.editorRequest);
  const [draft, setDraft] = useState<NameDraft | null>(null);
  const { active, views, linkSaved } = session;
  const { view } = views;

  const open = (query: SavedQuery, thenRun = false) => {
    const existing = session.tabs.find((tab) => tab.saved === query.name);
    const opened = existing ? session.activate(existing.id) : session.create(query.sql, query.name);
    if (opened && thenRun) void session.runs.run(query.sql);
  };

  const receive = useEffectEvent((request: EditorRequest) => {
    if (request.kind === "saved") {
      const query = saved?.find((item) => item.name === request.name);
      if (query) open(query, request.run);
    } else if (request.kind === "new") session.create();
    else session.openDraft(request.sql);
  });

  useEffect(() => {
    if (saved === null) void loadSaved();
  }, [saved]);

  useEffect(() => {
    if (!incoming || !view.current || (incoming.kind === "saved" && !saved)) return;
    return scheduleEditorRequest(incoming, connection, () => receive(incoming));
  }, [incoming, connection, saved, view]);

  const rename = (from: string, to: string) => {
    linkSaved((tab) => tab.saved === from, to);
  };

  const remove = (name: string) => {
    linkSaved((tab) => tab.saved === name, null);
  };

  const save = async (name?: string) => {
    const tab = session.currentTab();
    if (name !== undefined && namingFor(tab, draft) === null) return;
    const sql = views.text().trim();
    if (!sql || sql === placeholder().trim()) return toast(t("ui.editor.write_first"));
    const proposed = name ?? tab.saved;
    if (!proposed) return setDraft({ tab: tab.id, name: "" });
    const existing = getState().saved?.find((query) => query.name === tab.saved);
    try {
      const stored = await (await api()).saveQuery({
        name: proposed, sql, connection: existing?.connection ?? connection.name,
        description: existing?.description ?? null, previous_name: tab.saved,
      });
      linkSaved((item) => item.id === tab.id, stored.name);
      setDraft((current) => current?.tab === tab.id && current === draft ? null : current);
      await loadSaved();
      toast(t("ui.editor.saved", { name: stored.name }));
    } catch (error) {
      toast(errorMessage(error).message);
    }
  };

  const dirty = (tab: EditorTab) => {
    const stored = saved?.find((query) => query.name === tab.saved);
    return stored ? stored.sql.trim() !== tab.sql.trim() : false;
  };

  return {
    saved, open, rename, remove, save, dirty,
    current: saved?.find((query) => query.name === active.saved),
    naming: namingFor(active, draft),
    setNaming: (name: string | null) => setDraft(name === null ? null : { tab: active.id, name }),
  };
}
