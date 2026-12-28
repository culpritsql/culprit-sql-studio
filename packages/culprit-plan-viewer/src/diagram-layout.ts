import { isWrapper, rowsOut } from "./plan.js";
import type { ViewerNode, ViewerPlan } from "./viewer-plan.js";

export const CARD_W = 196;
const RESULT_HEIGHT = 24;
export const CARD_H = 74;
const GAP_X = 28;
const GAP_Y = 62;
export const PAD = 26;
const CHEAP_SHARE = 0.005;

/** Preserve operator order while shortening consecutive, identical wrappers. */
export function compactOperators(operators: readonly string[]): string {
  const labels: string[] = [];
  for (let start = 0; start < operators.length;) {
    const op = operators[start]!;
    let end = start + 1;
    while (end < operators.length && operators[end] === op) end++;
    const count = end - start;
    labels.push(count === 1 ? op : op + " ×" + count);
    start = end;
  }
  return labels.join(", ");
}

type DrawnNode = { node: ViewerNode; via: string[] };
type Box = DrawnNode & { x: number; y: number };
type Fold = { id: string; parent: number; count: number; share: number | null; x: number; y: number };

function subtreeSize(n: ViewerNode): number {
  return 1 + n.children.reduce((s, c) => s + subtreeSize(c), 0);
}

export function drawn(n: ViewerNode, total: number, keep: ReadonlySet<number>): DrawnNode {
  const via: string[] = [];
  let cur = n;
  while (isWrapper(cur, total) && !keep.has(cur.id) && cur.children[0]) {
    via.push(cur.op);
    cur = cur.children[0];
  }
  return { node: cur, via };
}

export function layout(root: ViewerNode, total: number, expanded: ReadonlySet<number>, keep: ReadonlySet<number>, weighed: boolean, subtreeShare: (n: ViewerNode) => number | null) {
  const boxes: Box[] = [];
  const folds: Fold[] = [];
  const parentOf = new Map<number, number>();
  let slot = 0;
  const place = (n: ViewerNode, via: string[], depth: number): number => {
    const visible: DrawnNode[] = [];
    const hidden: DrawnNode[] = [];
    for (const child of n.children) {
      const item = drawn(child, total, keep);
      const { id, subtree_cost } = item.node;
      const show = !weighed || total <= 0 || expanded.has(id) || keep.has(id) || subtree_cost / total >= CHEAP_SHARE;
      (show ? visible : hidden).push(item);
    }
    const xs = visible.map((k) => {
      parentOf.set(k.node.id, n.id);
      return place(k.node, k.via, depth + 1);
    });
    if (hidden.length > 0) {
      const fx = slot++;
      const shares = hidden.map((k) => subtreeShare(k.node));
      folds.push({
        id: `fold-${n.id}`,
        parent: n.id,
        count: hidden.reduce((s, k) => s + subtreeSize(k.node) + k.via.length, 0),
        share: shares.every((v) => v != null) ? shares.reduce((s: number, v) => s + (v ?? 0), 0) : null,
        x: fx,
        y: depth + 1,
      });
      xs.push(fx);
    }
    const x = xs.length ? (Math.min(...xs) + Math.max(...xs)) / 2 : slot++;
    boxes.push({ node: n, x, y: depth, via });
    return x;
  };
  const top = drawn(root, total, keep);
  place(top.node, top.via, 0);
  const maxX = Math.max(0, ...boxes.map((b) => b.x), ...folds.map((f) => f.x));
  const maxY = Math.max(0, ...boxes.map((b) => b.y), ...folds.map((f) => f.y));
  return {
    byId: new Map(boxes.map((box) => [box.node.id, box])),
    boxes,
    folds,
    parentOf,
    rootVia: top.via,
    width: PAD * 2 + (maxX + 1) * CARD_W + maxX * GAP_X,
    height: PAD * 2 + RESULT_HEIGHT + (maxY + 1) * CARD_H + maxY * GAP_Y,
  };
}

export const px = (x: number) => PAD + x * (CARD_W + GAP_X);
export const py = (y: number) => PAD + RESULT_HEIGHT + y * (CARD_H + GAP_Y);

export function diagramEdges(plan: ViewerPlan, positions: ReturnType<typeof layout>, hot: ReadonlySet<number>) {
  const { boxes, byId, folds, parentOf } = positions;
  const edges: { from: Box | Fold; to: Box; rows: number | null; hot: boolean; key: string; via: string[] }[] = [];
  boxes.forEach((b) => {
    const parent = parentOf.get(b.node.id);
    const to = parent != null ? byId.get(parent) : undefined;
    if (to) {
      edges.push({
        from: b,
        to,
        rows: rowsOut(plan, b.node),
        hot: hot.has(b.node.id) && hot.has(to.node.id),
        key: `${to.node.id}-${b.node.id}`,
        via: b.via,
      });
    }
  });
  folds.forEach((f) => {
    const parent = byId.get(f.parent);
    if (parent) edges.push({ from: f, to: parent, rows: null, hot: false, key: f.id, via: [] });
  });
  return edges;
}
