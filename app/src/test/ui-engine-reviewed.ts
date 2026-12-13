import type { Counts } from "./ui-engine-boundary";

// Reviewed counts at the start of the open-engine migration. Lower counts as sites move.
export const reviewed: Record<string, Counts> = {
  "packages/culprit-plan-viewer/src/DocdbWork.tsx": { b: 20, e: 3 },
  "packages/culprit-plan-viewer/src/ExtendedEventsViewer.tsx": { d: 3 },
  "packages/culprit-plan-viewer/src/NodeDetails.tsx": { d: 3, e: 7 },
  "packages/culprit-plan-viewer/src/PlanSurface.tsx": { d: 3, e: 1 },
  "packages/culprit-plan-viewer/src/PlanTypeSchema.tsx": { d: 1, e: 4 },
  "packages/culprit-plan-viewer/src/index.ts": { d: 2, e: 1 },
  "packages/culprit-plan-viewer/src/types.ts": { d: 10, e: 4 },
  "packages/culprit-wasm/src/index.ts": { d: 10 },
};
