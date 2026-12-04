import type { Counts } from "./ui-engine-boundary";

// Reviewed counts at the start of the open-engine migration. Lower counts as sites move.
export const reviewed: Record<string, Counts> = {
  "app/src/components/Jobs.tsx": { b: 1 },
  "app/src/components/RuntimeSpread.tsx": { e: 1 },
  "app/src/components/WaitsPanel.tsx": { c: 1 },
  "app/src/components/WhatChanged.tsx": { g: 1 },
  "app/src/components/WorkloadUnlock.tsx": { c: 3 },
  "app/src/lib/completion.ts": { f: 5 },
  "app/src/lib/editor-sql.ts": { a: 6, e: 2 },
  "app/src/lib/engines.ts": { a: 1, e: 1 },
  "app/src/lib/plans.ts": { g: 2 },
  "app/src/lib/schema-model.ts": { a: 8 },
  "app/src/lib/timeline-source.ts": { g: 4 },
  "app/src/views/Archives.tsx": { b: 1 },
  "app/src/views/Plans.tsx": { g: 1 },
  "app/src/views/archives/ArchiveConnectionForm.tsx": { b: 3, g: 3 },
  "app/src/views/connections/ConnectionSecurityFields.tsx": { b: 1 },
  "packages/culprit-plan-viewer/src/DocdbWork.tsx": { b: 20, e: 3 },
  "packages/culprit-plan-viewer/src/ExtendedEventsViewer.tsx": { d: 3 },
  "packages/culprit-plan-viewer/src/NodeDetails.tsx": { d: 3, e: 7 },
  "packages/culprit-plan-viewer/src/PlanSurface.tsx": { d: 3, e: 1 },
  "packages/culprit-plan-viewer/src/PlanTypeSchema.tsx": { d: 1, e: 4 },
  "packages/culprit-plan-viewer/src/host.tsx": { e: 1 },
  "packages/culprit-plan-viewer/src/index.ts": { d: 2, e: 1 },
  "packages/culprit-plan-viewer/src/types.ts": { d: 10, e: 4 },
  "packages/culprit-wasm/src/index.ts": { d: 10 },
};
