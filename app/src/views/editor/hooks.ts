import type { EditorView } from "@codemirror/view";
import { useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent, type PointerEvent as ReactPointerEvent, type RefObject } from "react";
import type { Finding } from "../../gen/Finding";
import { api } from "../../lib/api";
import { t } from "../../lib/i18n";
import { keys } from "../../lib/keys";
import { remember, rememberedAs } from "../../lib/prefs";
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

export function useLiveLint(connection: string, tab: { id: string; sql: string }, view: RefObject<EditorView | null>): LintResult | null {
  const [result, setResult] = useState<LintResult | null>(null);

  useEffect(() => {
    const source = tab.sql;
    view.current?.dispatch({ effects: setLintEffect.of({ source, findings: [] }) });
    if (!source || source === placeholder().trim() || !HAS_DDL.test(source)) return;
    let cancelled = false;
    const timer = window.setTimeout(() => {
      void api()
        .then((client) => cancelled ? [] : client.lintSql(connection, source))
        .then((findings) => {
          if (cancelled) return;
          setResult({ connection, tabId: tab.id, source, findings });
          view.current?.dispatch({ effects: setLintEffect.of({ source, findings }) });
        })
        .catch(() => { if (!cancelled) setResult(null); });
    }, 200);
    return () => {
      cancelled = true;
      window.clearTimeout(timer);
    };
  }, [tab.id, tab.sql, connection, view]);

  return result?.connection === connection && result.tabId === tab.id && result.source === tab.sql ? result : null;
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

/**
 * The editor's share of the height above its output (remembered), the box it divides, the splitter's drag, and its
 * keys (`splitAfterKey`).
 */
export function useSplit(): {
  split: number;
  body: RefObject<HTMLDivElement | null>;
  drag: (event: ReactPointerEvent) => void;
  keys: (event: ReactKeyboardEvent) => void;
} {
  const [split, setSplit] = useState(() => rememberedAs(SPLIT_KEY, (v) => clampSplit(Number(v) || 0.45), 0.45));
  const body = useRef<HTMLDivElement>(null);
  const drag = (event: ReactPointerEvent) => {
    const box = body.current?.getBoundingClientRect();
    if (!box) return;
    event.preventDefault();
    let latest = split;
    const move = (e: PointerEvent) => {
      latest = clampSplit((e.clientY - box.top) / box.height);
      setSplit(latest);
    };
    const up = () => {
      window.removeEventListener("pointermove", move);
      window.removeEventListener("pointerup", up);
      remember(SPLIT_KEY, String(latest));
    };
    window.addEventListener("pointermove", move);
    window.addEventListener("pointerup", up);
  };
  const keys = (event: ReactKeyboardEvent) => {
    const next = splitAfterKey(event.key, split);
    if (next === null) return;
    event.preventDefault();
    event.stopPropagation();
    setSplit(next);
    remember(SPLIT_KEY, String(next));
  };
  return { split, body, drag, keys };
}
