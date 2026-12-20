import { allNodes } from "./plan.js";
import type { ViewerNode } from "./viewer-plan.js";

/** Record ancestry once so revealing many search matches never rewalks the tree for each hit. */
export function operatorTree(root: ViewerNode) {
  const nodes = allNodes(root);
  const parent = new Map<number, number>();
  for (const node of nodes) {
    for (const child of node.children) parent.set(child.id, node.id);
  }

  function pathsTo(ids: Iterable<number>): Set<number> {
    const path = new Set<number>();
    for (const target of ids) {
      let id: number | undefined = target;
      if (id !== root.id && !parent.has(id)) continue;
      while (id !== undefined && !path.has(id)) {
        path.add(id);
        id = parent.get(id);
      }
    }
    return path;
  }

  return { nodes, pathsTo };
}

export function heat(share: number, low = "transparent"): string {
  if (share >= 0.3) return "var(--heat-4)";
  if (share >= 0.15) return "var(--heat-3)";
  if (share >= 0.05) return "var(--heat-2)";
  if (share >= 0.01) return "var(--heat-1)";
  return low;
}
