import { useRef, useState, type PointerEvent } from "react";

type HandleEvent = PointerEvent<HTMLDivElement>;
type Measure = (point: Pick<HandleEvent, "clientX" | "clientY">) => number;
type Drag = { pointerId: number; measure: Measure; latest: number | null };

/** A captured pointer owns the preview. Only its completed drag can change the stored size. */
export function usePaneResize(size: number, begin: (event: HandleEvent) => Measure | null, save: (size: number) => void) {
  const drag = useRef<Drag | null>(null);
  const [preview, setPreview] = useState<number | null>(null);

  function start(event: HandleEvent) {
    if (drag.current || event.button !== 0 || !event.isPrimary) return;
    const measure = begin(event);
    if (!measure) return;
    event.preventDefault();
    event.currentTarget.setPointerCapture(event.pointerId);
    drag.current = { pointerId: event.pointerId, measure, latest: null };
    setPreview(size);
  }

  function move(event: HandleEvent) {
    const active = drag.current;
    if (!active || active.pointerId !== event.pointerId) return;
    active.latest = active.measure(event);
    setPreview(active.latest);
  }

  function cancel() {
    drag.current = null;
    setPreview(null);
  }

  function finish(event: HandleEvent) {
    const active = drag.current;
    if (!active || active.pointerId !== event.pointerId) return;
    cancel();
    if (event.type === "pointerup" && active.latest !== null) save(active.latest);
  }

  return {
    size: preview ?? size, cancel,
    pointers: {
      "data-resizing": preview === null ? undefined : true,
      onPointerDown: start, onPointerMove: move, onPointerUp: finish, onPointerCancel: finish, onLostPointerCapture: finish,
    },
  };
}
