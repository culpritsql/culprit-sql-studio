import { expect, test } from "bun:test";
import { compactOperators, diagramEdges, drawn, layout } from "../../../packages/culprit-plan-viewer/src/diagram-layout";
import { costBasis, planPresentation } from "../../../packages/culprit-plan-viewer/src/plan";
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

test("a missing cost projection cannot fold real branches or assign percentages", () => {
  const branch = { ...operator(1, 0.003, [operator(2, 0.003)]), op: "Compute Scalar" };
  const root = operator(0, 0.006, [branch, operator(3, 0.003)]);
  const plan = partial<Plan>({ root });
  const shares = planPresentation((key) => key).planShares(plan);
  expect(shares.cost.size).toBe(0);
  expect(shares.total).toBe(0);
  const positions = layout(root, costBasis(plan), none, none, true, () => null);
  expect(positions.boxes).toHaveLength(4);
  expect(positions.folds).toHaveLength(0);
});

test("a small estimated join uses the owner's cost distribution without assigning a hot spot", () => {
  const root = operator(0, 0.006, [operator(1, 0.003), operator(2, 0.003)]);
  const plan = partial<Plan>({
    root, facts: {}, kind: "estimated",
    view: {
      kind: "estimated", cost_basis: 0.006, weighed: true, real_work: false, hottest_cost: null,
      nodes: [0, 1, 2].map((id) => ({
        id, cost_share: null, subtree_cost_share: null, uncosted: false, guess: null,
        layout_own_share: id === 0 ? 0 : 0.5, layout_subtree_share: id === 0 ? 1 : 0.5,
      })),
    },
  });
  const { planShares } = planPresentation((key) => key);
  const shares = planShares(plan);
  expect([...shares.cost.values()]).toEqual([0, 0.5, 0.5]);
  expect(shares.stated.get(1)).toBe(0.5);
  expect(shares.hottest).toBeNull();
  const positions = layout(root, costBasis(plan), none, none, true, () => null);
  expect(positions.folds).toHaveLength(0);
  plan.view!.nodes[1]!.uncosted = true;
  expect([...planShares(plan).cost.values()]).toEqual([null, null, null]);
  plan.view!.nodes[1]!.uncosted = false;
  plan.view!.nodes[2]!.guess = "rows";
  expect([...planShares(plan).cost.values()]).toEqual([null, null, null]);
});

test("operator captions compact only adjacent wrappers in execution order", () => {
  expect(compactOperators(["Compute Scalar", "Compute Scalar", "Result", "Compute Scalar"])).toBe("Compute Scalar ×2, Result, Compute Scalar");
});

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
