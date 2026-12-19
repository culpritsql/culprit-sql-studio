import { expect, test } from "bun:test";
import { diagramEdges, drawn, layout } from "../../../packages/culprit-plan-viewer/src/diagram-layout";
import { operatorTree } from "../../../packages/culprit-plan-viewer/src/operator-tree";
import type { Plan } from "../gen/Plan";
import type { PlanNode } from "../gen/PlanNode";
import { partial } from "../test/fixtures";

function operator(id: number, subtreeCost: number, children: PlanNode[] = []): PlanNode {
  return partial<PlanNode>({
    id, op: "Scan", children, subtree_cost: subtreeCost, self_cost: 0,
    warnings: [], facts: { estimated_rows_unavailable: true },
  });
}

const none = new Set<number>();

test("search opens just the paths to known operators, sharing ancestors between hits", () => {
  const branch = operator(2, 0.1, [operator(3, 0), operator(4, 0)]);
  const root = operator(0, 100, [operator(1, 50), branch]);
  const tree = operatorTree(root);
  const expanded = tree.pathsTo([3, 4, 3, 9999]);
  expect(expanded).toEqual(new Set([0, 2, 3, 4]));
  expect(tree.pathsTo([9999])).toEqual(none);
  const visible = layout(root, 100, expanded, none, true, () => null);
  expect(visible.folds).toHaveLength(0);
  expect(visible.parentOf.get(4)).toBe(2);
  expect(visible.byId.get(2)?.y).toBe(1);
});

test("folds count hidden wrappers and disclose only complete subtree shares", () => {
  const wrapper = { ...operator(2, 0.3, [operator(3, 0.3)]), op: "Result" };
  const root = operator(0, 100, [operator(1, 0.5), wrapper, operator(4, 0.1)]);
  expect(drawn(wrapper, 100, none).via).toEqual(["Result"]);
  expect(drawn(wrapper, 100, new Set([2])).node.id).toBe(2);
  const missing = layout(root, 100, none, none, true, (n) => n.id === 4 ? null : 0);
  expect(missing.byId.has(1)).toBe(true);
  expect(missing.folds).toHaveLength(1);
  expect(missing.folds[0]).toMatchObject({ parent: 0, count: 3, share: null });
  const measured = layout(root, 100, none, none, true, () => 0);
  expect(measured.folds[0]?.share).toBe(0);
  const unweighed = layout(root, 100, none, none, false, () => null);
  expect(unweighed.folds).toHaveLength(0);
  expect(unweighed.byId.get(3)?.via).toEqual(["Result"]);
});

test("diagram edges retain observed zero rows and distinguish unknown counts", () => {
  const root = operator(0, 100, [{ ...operator(1, 50), act_rows: 0 }, operator(2, 50)]);
  const positions = layout(root, 100, none, none, true, () => null);
  const edges = diagramEdges(partial<Plan>({ root }), positions, new Set([0, 1]));
  expect(edges).toHaveLength(2);
  expect(edges[0]).toMatchObject({ key: "0-1", rows: 0, hot: true });
  expect(edges[1]).toMatchObject({ key: "0-2", rows: null, hot: false });
});
