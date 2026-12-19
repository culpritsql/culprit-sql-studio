import { usePaneResize } from "../../lib/use-pane-resize";
import { PanelLeftOpen } from "lucide-react";
import { type CSSProperties, type KeyboardEvent, type ReactNode, useCallback, useEffect, useRef, useState } from "react";
import { useHotkeys } from "../../lib/hotkeys";
import { t } from "../../lib/i18n";
import { remember, rememberedAs } from "../../lib/prefs";
import { TableList } from "./TableList";
import type { SchemaTables } from "./useSchemaTables";

const WIDTH_KEY = "culprit.schema.listWidth";
const COLLAPSED_KEY = "culprit.schema.listCollapsed";
const MIN_WIDTH = 220;
const MAX_WIDTH = 460;
const DEFAULT_WIDTH = 290;

function boundedWidth(width: number) {
  return Math.min(MAX_WIDTH, Math.max(MIN_WIDTH, width));
}

/** Keep the pane preferences in memory across comparisons, even if storage is unavailable. */
export function useTablePane() {
  const [width, setWidth] = useState(() => rememberedAs(WIDTH_KEY, (v) => boundedWidth(Number(v) || DEFAULT_WIDTH), DEFAULT_WIDTH));
  const [collapsed, setCollapsed] = useState(() => rememberedAs(COLLAPSED_KEY, (v) => v === "1", false));
  function toggle() {
    remember(COLLAPSED_KEY, collapsed ? "0" : "1");
    setCollapsed(!collapsed);
  }
  function saveWidth(next: number) {
    remember(WIDTH_KEY, String(next));
    setWidth(next);
  }
  return { width, collapsed, toggle, saveWidth };
}

type TablePaneProps = {
  pane: ReturnType<typeof useTablePane>;
  tables: SchemaTables;
  onCompare: () => void;
  children: ReactNode;
};

function useTableSearch(collapsed: boolean, toggle: () => void) {
  const search = useRef<HTMLInputElement>(null);
  const focusFrame = useRef<number | null>(null);
  const cancelFocus = useCallback(() => {
    if (focusFrame.current !== null) cancelAnimationFrame(focusFrame.current);
    focusFrame.current = null;
  }, []);
  useEffect(() => cancelFocus, [cancelFocus]);

  useHotkeys({
    "[": toggle,
    "/": () => {
      if (collapsed) toggle();
      cancelFocus();
      focusFrame.current = requestAnimationFrame(() => {
        focusFrame.current = null;
        search.current?.focus();
      });
    },
  });
  return search;
}

const WIDTH_STEP = 10;

function useListResize({ width, saveWidth }: TablePaneProps["pane"]) {
  const drag = usePaneResize(width, (event) => {
    const startX = event.clientX;
    const direction = getComputedStyle(event.currentTarget).direction === "rtl" ? -1 : 1;
    return ({ clientX }) => boundedWidth(width + direction * (clientX - startX));
  }, saveWidth);

  function keyDown(event: KeyboardEvent<HTMLDivElement>) {
    const direction = getComputedStyle(event.currentTarget).direction === "rtl" ? -1 : 1;
    const step = direction * WIDTH_STEP;
    let next: number;
    switch (event.key) {
      case "Home": next = MIN_WIDTH; break;
      case "End": next = MAX_WIDTH; break;
      case "ArrowLeft": next = drag.size - step; break;
      case "ArrowRight": next = drag.size + step; break;
      default: return;
    }
    event.preventDefault();
    drag.cancel();
    saveWidth(boundedWidth(next));
  }

  return { width: drag.size, cancel: drag.cancel, pointers: drag.pointers, keyDown };
}

export function TablePane({ pane, tables, onCompare, children }: TablePaneProps) {
  const { width, pointers, keyDown, cancel } = useListResize(pane);
  const { collapsed, saveWidth } = pane;
  function toggle() {
    cancel();
    pane.toggle();
  }
  const search = useTableSearch(collapsed, toggle);
  const { advising, move, showAdvisor, hideAdvisor } = tables;
  // The advisor owns these movement keys while it is open.
  useHotkeys({
    j: () => move(1),
    k: () => move(-1),
    ArrowDown: () => move(1),
    ArrowUp: () => move(-1),
  }, !advising);
  useHotkeys({
    a: showAdvisor,
    ...(advising ? { Escape: hideAdvisor } : {}),
  });

  return (
    <div className={`schema ${collapsed ? "collapsed" : ""}`} style={{ "--list-w": `${width}px` } as CSSProperties}>
      {collapsed ? (
        <div className="schema-rail">
          <button type="button" className="btn ghost icon" title={t("ui.schema.show_tables", { key: "[" })} onClick={toggle}>
            <PanelLeftOpen size={15} />
          </button>
        </div>
      ) : (
        <>
          <TableList tables={tables} searchRef={search} onCollapse={toggle} onCompare={onCompare} />
          <div
            className="schema-resizer"
            {...pointers}
            role="separator" tabIndex={0} aria-orientation="vertical"
            aria-label={t("ui.schema.tables")} aria-valuenow={Math.round(width)}
            aria-valuemin={MIN_WIDTH} aria-valuemax={MAX_WIDTH}
            onKeyDown={keyDown}
            onDoubleClick={() => saveWidth(DEFAULT_WIDTH)}
            title={t("ui.common.drag_to_resize")}
          />
        </>
      )}
      <section className="schema-main">{children}</section>
    </div>
  );
}
