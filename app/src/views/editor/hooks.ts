import type { EditorView } from "@codemirror/view";
import { useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent, type RefObject } from "react";
import type { Finding } from "../../gen/Finding";
import { api } from "../../lib/api";
import { t } from "../../lib/i18n";
import { keys } from "../../lib/keys";
import { allLintFixes, lintFix } from "../../lib/lint-fixes";
import { remember, rememberedAs } from "../../lib/prefs";
import { toast } from "../../lib/store";
import { setLintEffect } from "./codemirror";

/** The text a new tab starts with, in the app's language: never run, saved or linted. */
export function placeholder(): string {
  return `${t("ui.editor.placeholder", { run: keys("⌘↵"), explain: keys("⌘E"), save: keys("⌘S") })}\n`;
}

/** SQL that could hold DDL; anything else skips the migration linter altogether. */
const HAS_DDL = /\b(create|alter|drop|truncate|rename|reindex|vacuum|cluster)\b/i;

/**
 * The migration linter's findings for the visible tab, shown as marks in the editor too. It runs 200 ms after typing
 * stops, only on SQL with DDL keywords, and clears when the tab or connection changes.
 */
type LintResult = { connection: string; tabId: string; source: string; findings: Finding[] };

export function useLiveLint(connection: string, tab: { id: string; sql: string }, view: RefObject<EditorView | null>) {
  const [result, setResult] = useState<LintResult | null>(null);

  useEffect(() => {
    const source = tab.sql;
    view.current?.dispatch({ effects: setLintEffect.of({ source, findings: [] }) });
    if (!source || source === placeholder().trim() || !HAS_DDL.test(source)) return;
    const owner = new AbortController();
    const timer = window.setTimeout(() => {
      void api(owner.signal)
        .then((client) => owner.signal.aborted ? [] : client.lintSql(connection, source))
        .then((findings) => {
          if (owner.signal.aborted) return;
          setResult({ connection, tabId: tab.id, source, findings });
          view.current?.dispatch({ effects: setLintEffect.of({ source, findings }) });
        })
        .catch(() => { if (!owner.signal.aborted) setResult(null); });
    }, 200);
    return () => {
      owner.abort();
      window.clearTimeout(timer);
    };
  }, [tab.id, tab.sql, connection, view]);

  const live = result?.connection === connection && result.tabId === tab.id && result.source === tab.sql ? result : null;
  const onFix = (finding: Finding) => {
    const editor = view.current;
    if (!editor || !live) return;
    const fix = lintFix(editor.state.doc.toString(), finding, live.source);
    if (!fix) return;
    editor.dispatch({ changes: fix.change });
    toast(fix.message);
  };

  const onFixAll = () => {
    const editor = view.current;
    if (!editor || !live) return;
    const { changes, applied } = allLintFixes(editor.state.doc.toString(), live.findings, live.source);
    if (applied === 0) return;
    editor.dispatch({ changes });
    toast(t("ui.editor.applied_fixes", { count: applied }));
  };
  return { findings: live?.findings ?? [], onFix, onFixAll };
}

const SPLIT_KEY = "culprit.editor.split";

const MIN_SPLIT = 0.2;
const MAX_SPLIT = 0.8;
const clampSplit = (value: number) => Math.min(MAX_SPLIT, Math.max(MIN_SPLIT, value));

/** Where a key moves the splitter: arrows by a twentieth, Page keys by a fifth, Home and End to either limit. Null for
 * any other key. */
export function splitAfterKey(key: string, split: number): number | null {
  const to: Record<string, number> = {
    ArrowUp: split - 0.05,
    ArrowDown: split + 0.05,
    PageUp: split - 0.2,
    PageDown: split + 0.2,
    Home: MIN_SPLIT,
    End: MAX_SPLIT,
  };
  return key in to ? clampSplit(to[key]!) : null;
}

/** A captured pointer owns its preview. Only releasing that pointer commits the preference. */
export function splitGesture(pointerId: number, box: Pick<DOMRect, "top" | "height">, initial: number) {
  let latest = initial;
  return {
    pointerId,
    move(clientY: number) {
      latest = clampSplit((clientY - box.top) / box.height);
      return latest;
    },
    finish(type: string) {
      return type === "pointerup" ? latest : initial;
    },
  };
}

/** The splitter owns pointer capture, so leaving the editor also retires a drag. */
export function useSplit() {
  const [split, setSplit] = useState(() => rememberedAs(SPLIT_KEY, (v) => clampSplit(Number(v) || 0.45), 0.45));
  const body = useRef<HTMLDivElement>(null);
  const drag = useRef<ReturnType<typeof splitGesture> | null>(null);
  const start = (event: ReactPointerEvent<HTMLDivElement>) => {
    const box = body.current?.getBoundingClientRect();
    if (drag.current || !box || box.height <= 0) return;
    event.preventDefault();
    event.currentTarget.setPointerCapture(event.pointerId);
    drag.current = splitGesture(event.pointerId, box, split);
  };
  const move = (event: ReactPointerEvent) => {
    const active = drag.current;
    if (active && active.pointerId === event.pointerId) setSplit(active.move(event.clientY));
  };
  const finish = (event: ReactPointerEvent) => {
    const active = drag.current;
    if (!active || active.pointerId !== event.pointerId) return;
    drag.current = null;
    const value = active.finish(event.type);
    setSplit(value);
    if (event.type === "pointerup") remember(SPLIT_KEY, String(value));
  };
  const keys = (event: ReactKeyboardEvent) => {
    const next = splitAfterKey(event.key, split);
    if (next === null) return;
    event.preventDefault();
    event.stopPropagation();
    setSplit(next);
    remember(SPLIT_KEY, String(next));
  };
  return {
    split, body, keys,
    pointers: { onPointerDown: start, onPointerMove: move, onPointerUp: finish, onPointerCancel: finish, onLostPointerCapture: finish },
  };
}
