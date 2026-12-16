import { useEffect, useState, type RefObject } from "react";

/** Which edges of a scrolling box have content cut off behind them. */
export type OverflowEdges = { top: boolean; bottom: boolean };

const NONE: OverflowEdges = { top: false, bottom: false };

/** A pixel of slack, so sub-pixel scroll positions don't flicker a fade on and off. */
export function overflowEdges({ scrollTop, clientHeight, scrollHeight }: { scrollTop: number; clientHeight: number; scrollHeight: number }): OverflowEdges {
  return { top: scrollTop > 1, bottom: scrollTop + clientHeight < scrollHeight - 1 };
}

/** The cut-off edges of `ref`'s box, kept current as it scrolls, resizes or gains and loses rows. */
export function useOverflowEdges(ref: RefObject<HTMLElement | null>): OverflowEdges {
  const [edges, setEdges] = useState(NONE);
  useEffect(() => {
    const node = ref.current;
    if (!node) return;
    const measure = () => {
      const next = overflowEdges(node);
      setEdges((before) => (before.top === next.top && before.bottom === next.bottom ? before : next));
    };
    measure();
    node.addEventListener("scroll", measure, { passive: true });
    const resized = typeof ResizeObserver === "undefined" ? null : new ResizeObserver(measure);
    resized?.observe(node);
    const changed = new MutationObserver(measure);
    changed.observe(node, { childList: true, subtree: true });
    return () => {
      node.removeEventListener("scroll", measure);
      resized?.disconnect();
      changed.disconnect();
    };
  }, [ref]);
  return edges;
}
