import {
  useCallback, useEffect, useLayoutEffect, useRef, useState,
  type KeyboardEvent, type MouseEvent, type PointerEvent, type RefObject,
} from "react";

const MIN_FIT = 0.45;
const MIN_ZOOM = 0.25;
const MAX_ZOOM = 1.8;

const ZOOM_STEP = 0.15;
const WHEEL_SENSITIVITY = 0.0025;
const DRAG_THRESHOLD_PX = 5;

type Canvas = RefObject<HTMLDivElement | null>;
type ZoomBy = (direction: 1 | -1) => void;

function boundedZoom(value: number): number {
  return Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, value));
}

function usePointerPan() {
  const [isPanning, setIsPanning] = useState(false);
  const origin = useRef<{ pointer: number; x: number; y: number; left: number; top: number } | null>(null);
  const dragged = useRef(false);

  function begin(event: PointerEvent<HTMLDivElement>) {
    if (event.button !== 0 || origin.current) return;
    dragged.current = false;
    origin.current = {
      pointer: event.pointerId,
      x: event.clientX,
      y: event.clientY,
      left: event.currentTarget.scrollLeft,
      top: event.currentTarget.scrollTop,
    };
  }

  function move(event: PointerEvent<HTMLDivElement>) {
    const start = origin.current;
    if (!start || start.pointer !== event.pointerId) return;
    const dx = event.clientX - start.x;
    const dy = event.clientY - start.y;
    if (!dragged.current) {
      if (Math.hypot(dx, dy) <= DRAG_THRESHOLD_PX) return;
      dragged.current = true;
      setIsPanning(true);
    }
    event.currentTarget.scrollLeft = start.left - dx;
    event.currentTarget.scrollTop = start.top - dy;
  }

  function end(event: PointerEvent<HTMLDivElement>) {
    if (origin.current?.pointer !== event.pointerId) return;
    origin.current = null;
    setIsPanning(false);
  }

  // A drag may synthesize a click. A new pointer press or keyboard activation owns its own selection.
  function suppressDragClick(event: MouseEvent<HTMLDivElement>) {
    if (!dragged.current || event.detail === 0) return;
    dragged.current = false;
    event.stopPropagation();
    event.preventDefault();
  }

  return {
    isPanning,
    gestures: {
      onPointerDown: begin, onPointerMove: move, onPointerUp: end,
      onPointerCancel: end, onPointerLeave: end, onClickCapture: suppressDragClick,
    },
  };
}

function useWheelZoom(scroller: Canvas, zoomRef: RefObject<number>, setZoom: (value: number) => void) {
  useEffect(() => {
    const el = scroller.current;
    if (!el) return;
    let frame: number | undefined;
    function wheel(event: WheelEvent) {
      if (!el || !(event.ctrlKey || event.metaKey)) return;
      event.preventDefault();
      const old = zoomRef.current;
      const next = boundedZoom(+(old * Math.exp(-event.deltaY * WHEEL_SENSITIVITY)).toFixed(3));
      if (next === old) return;
      const rect = el.getBoundingClientRect();
      const x = event.clientX - rect.left;
      const y = event.clientY - rect.top;
      const worldX = (el.scrollLeft + x) / old;
      const worldY = (el.scrollTop + y) / old;
      setZoom(next);
      if (frame !== undefined) cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        el.scrollLeft = Math.max(0, worldX * next - x);
        el.scrollTop = Math.max(0, worldY * next - y);
      });
    }
    el.addEventListener("wheel", wheel, { passive: false });
    return () => {
      el.removeEventListener("wheel", wheel);
      if (frame !== undefined) cancelAnimationFrame(frame);
    };
  }, [scroller, zoomRef, setZoom]);
}

function useViewportBounds(scroller: Canvas, zoom: number, width: number, height: number) {
  const [bounds, setBounds] = useState({ left: 0, top: 0, clientW: 0, clientH: 0 });
  useEffect(() => {
    const element = scroller.current;
    if (!element) return;
    const update = () => setBounds({
      left: element.scrollLeft, top: element.scrollTop, clientW: element.clientWidth, clientH: element.clientHeight,
    });
    update();
    element.addEventListener("scroll", update, { passive: true });
    const observer = typeof ResizeObserver !== "undefined" ? new ResizeObserver(update) : null;
    observer?.observe(element);
    return () => {
      element.removeEventListener("scroll", update);
      observer?.disconnect();
    };
  }, [scroller, zoom, width, height]);
  return bounds;
}

function useRevealSelection(scroller: Canvas, selected: number, zoom: number) {
  useLayoutEffect(() => {
    const canvas = scroller.current;
    const card = canvas?.querySelector<HTMLElement>(`[data-node="${selected}"]`);
    if (!canvas || !card) return;
    const box = canvas.getBoundingClientRect();
    const item = card.getBoundingClientRect();
    if (item.top < box.top || item.bottom > box.bottom) canvas.scrollTop += item.top - box.top - (box.height - item.height) / 2;
    if (item.left < box.left || item.right > box.right) canvas.scrollLeft += item.left - box.left - (box.width - item.width) / 2;
  }, [scroller, selected, zoom]);
}

function zoomKeys(event: KeyboardEvent, zoomBy: ZoomBy, fit: () => void) {
  if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return;
  if ((event.target as Element).closest("input, textarea, select, [contenteditable=true]")) return;
  switch (event.key) {
    case "+":
    case "=": zoomBy(1); break;
    case "-": zoomBy(-1); break;
    case "0": fit(); break;
    default: return;
  }
  event.preventDefault();
}

type ViewportOptions = {
  width: number;
  height: number;
  selected: number;
  initialZoom?: number;
  zoom?: number;
  onZoomChange?: (zoom: number) => void;
};

export function useDiagramViewport({ width, height, selected, initialZoom, zoom: controlled, onZoomChange }: ViewportOptions) {
  const scroller = useRef<HTMLDivElement>(null);
  const [ownZoom, setOwnZoom] = useState(initialZoom ?? 1);
  const zoom = controlled ?? ownZoom;
  const zoomRef = useRef(zoom);
  useLayoutEffect(() => { zoomRef.current = zoom; }, [zoom]);
  const setZoom = useCallback((value: number) => {
    const next = boundedZoom(value);
    setOwnZoom(next);
    onZoomChange?.(next);
  }, [onZoomChange]);

  const fit = useCallback(() => {
    const box = scroller.current?.getBoundingClientRect();
    if (box?.width) setZoom(Math.max(MIN_FIT, Math.min(1, (box.width - 8) / width)));
  }, [width, setZoom]);
  const fitted = useRef(initialZoom != null || controlled != null);
  useLayoutEffect(() => {
    if (fitted.current) return;
    fitted.current = true;
    fit();
  }, [fit]);

  useWheelZoom(scroller, zoomRef, setZoom);
  useRevealSelection(scroller, selected, zoom);
  const viewport = useViewportBounds(scroller, zoom, width, height);
  const zoomBy: ZoomBy = (direction) => setZoom(+(zoom + direction * ZOOM_STEP).toFixed(2));
  const controls = { zoom, zoomBy, fit, reset: () => setZoom(1) };
  const onKeyDown = (event: KeyboardEvent) => zoomKeys(event, zoomBy, fit);
  const pan = usePointerPan();
  return { scroller, controls, onKeyDown, viewport, ...pan };
}

export type ZoomControlsProps = ReturnType<typeof useDiagramViewport>["controls"];
