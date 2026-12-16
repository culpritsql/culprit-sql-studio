import { type RefObject, useLayoutEffect } from "react";

type Span = { left: number; right: number };

/** How far to move a popup along the inline axis so it sits inside `box` with `margin` to spare; 0 when it fits. */
export function inlineShift(popup: Span, box: Span, margin = 8): number {
  if (popup.right - popup.left > box.right - box.left - 2 * margin) return box.left + margin - popup.left;
  if (popup.left < box.left + margin) return box.left + margin - popup.left;
  if (popup.right > box.right - margin) return box.right - margin - popup.right;
  return 0;
}

/** The box that would cut an element off: its nearest scrolling or clipping ancestor, else the window. */
function clippingBox(element: HTMLElement): Span {
  for (let parent = element.parentElement; parent; parent = parent.parentElement) {
    const overflow = getComputedStyle(parent).overflowX;
    if (overflow !== "visible") return parent.getBoundingClientRect();
  }
  return { left: 0, right: window.innerWidth };
}

/** While `open`, keeps the popup in `ref` from running past the edge of whatever would clip it. */
export function useKeepInside(ref: RefObject<HTMLElement | null>, open: boolean): void {
  useLayoutEffect(() => {
    const popup = ref.current;
    if (!open || !popup) return;
    popup.style.translate = "";
    const shift = inlineShift(popup.getBoundingClientRect(), clippingBox(popup));
    if (shift !== 0) popup.style.translate = `${shift}px 0`;
  }, [ref, open]);
}
