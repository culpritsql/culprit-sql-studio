import { PanelLeftOpen } from "lucide-react";
import { type CSSProperties, type PointerEvent, type ReactNode, useCallback, useEffect, useRef, useState } from "react";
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

type Drag = { pointerId: number; startX: number; startWidth: number; direction: 1 | -1 };

function draggedWidth(drag: Drag, clientX: number) {
  return boundedWidth(drag.startWidth + drag.direction * (clientX - drag.startX));
}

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

function useListResize({ width, saveWidth }: TablePaneProps["pane"]) {
  const drag = useRef<Drag | null>(null);
  const [preview, setPreview] = useState<number | null>(null);
  const release = useCallback(() => {
    if (!drag.current) return;
    drag.current = null;
    document.body.classList.remove("resizing");
  }, []);
  useEffect(() => release, [release]);

  function clearPreview() {
    release();
    setPreview(null);
  }

  // Pointer capture keeps the drag on the handle. Only a completed gesture changes the preference.
  function startResize(event: PointerEvent<HTMLDivElement>) {
    if (drag.current) return;
    event.preventDefault();
    event.currentTarget.setPointerCapture(event.pointerId);
    drag.current = {
      pointerId: event.pointerId,
      startX: event.clientX,
      startWidth: width,
      direction: getComputedStyle(event.currentTarget).direction === "rtl" ? -1 : 1,
    };
    document.body.classList.add("resizing");
  }

  function resize(event: PointerEvent<HTMLDivElement>) {
    const active = drag.current;
    if (active && active.pointerId === event.pointerId) setPreview(draggedWidth(active, event.clientX));
  }

  function finishResize(event: PointerEvent<HTMLDivElement>) {
    const active = drag.current;
    if (!active || active.pointerId !== event.pointerId) return;
    clearPreview();
    if (event.type === "pointerup") saveWidth(draggedWidth(active, event.clientX));
  }

  return { width: preview ?? width, startResize, resize, finishResize, clearPreview };
}

export function TablePane({ pane, tables, onCompare, children }: TablePaneProps) {
  const { width, startResize, resize, finishResize, clearPreview } = useListResize(pane);
  const { collapsed, saveWidth } = pane;
  function toggle() {
    clearPreview();
    pane.toggle();
  }
  const search = useTableSearch(collapsed, toggle);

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
            onPointerDown={startResize}
            onPointerMove={resize}
            onPointerUp={finishResize}
            onPointerCancel={finishResize}
            onLostPointerCapture={finishResize}
            onDoubleClick={() => saveWidth(DEFAULT_WIDTH)}
            title={t("ui.common.drag_to_resize")}
          />
        </>
      )}
      <section className="schema-main">{children}</section>
    </div>
  );
}
