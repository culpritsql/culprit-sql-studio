import { useMemo, useState, type ReactNode } from "react";
import { useViewer } from "./host.js";
import { allNodes, type PlanQueryIdentity } from "./plan.js";
import { PlanDiffDetails, type DiffShortcuts, type DiffTab } from "./PlanDiffDetails.js";
import { comparisonSides, PlanDiffSides, type PlanDiffLook } from "./PlanDiffSides.js";
import { PlanDiffVerdict } from "./PlanDiffVerdict.js";
import type { PlanViewerTheme } from "./PlanViewer.js";
import type { PlanDiff } from "./types.js";
import type { ViewerPlan } from "./viewer-plan.js";

export { PropsCompare } from "./PlanDiffProperties.js";
export type { PlanDiffLook } from "./PlanDiffSides.js";

export type PlanDiffNavigation = {
  tab: DiffTab;
  selectTab: (tab: DiffTab) => void;
  step: (direction: -1 | 1) => void;
};

export type PlanDiffViewerProps = {
  a: ViewerPlan;
  b: ViewerPlan;
  /** A host may show both plans while comparison is in progress or unavailable. */
  diff: PlanDiff | null;
  comparisonStatus?: ReactNode;
  nameA?: string;
  nameB?: string;
  queryA?: PlanQueryIdentity | null;
  queryB?: PlanQueryIdentity | null;
  defaultLook?: PlanDiffLook;
  defaultSync?: boolean;
  onLookChange?: (look: PlanDiffLook) => void;
  onSyncChange?: (sync: boolean) => void;
  toolbarStart?: ReactNode | ((navigation: PlanDiffNavigation) => ReactNode);
  toolbarActions?: ReactNode;
  /** Hints for keyboard shortcuts registered by the embedding application. */
  shortcuts?: DiffShortcuts;
  theme?: PlanViewerTheme;
  className?: string;
};

type Pair = { a: number | null; b: number | null };
type Selection = Pair & { active: number | null };

function useSelection(a: ViewerPlan, b: ViewerPlan, diff: PlanDiff | null) {
  const view = useMemo(() => comparisonSides(diff), [diff]);
  const owner = useMemo(() => Symbol(), [a, b, diff]);
  const [picked, setPicked] = useState<{ owner: symbol; selection: Selection }>();
  const current = picked?.owner === owner ? picked.selection : null;
  const [tab, selectTab] = useState<DiffTab>("changes");

  const select = (pair: Pair, active: number | null = null) => {
    const selection = {
      active,
      a: pair.a ?? (pair.b == null ? null : view.b.matches.get(pair.b) ?? null),
      b: pair.b ?? (pair.a == null ? null : view.a.matches.get(pair.a) ?? null),
    };
    setPicked({ owner, selection });
  };
  const pickChange = (index: number) => {
    const change = diff?.changes[index];
    if (change) select(change, index);
  };
  const showProperties = (pair: Pair) => {
    select(pair);
    selectTab("props");
  };
  const step = (direction: -1 | 1) => {
    if (!diff?.changes.length) return;
    const next = current?.active == null ? 0 : current.active + direction;
    pickChange(Math.max(0, Math.min(diff.changes.length - 1, next)));
  };
  return {
    active: current?.active ?? null, pickA: current?.a ?? null, pickB: current?.b ?? null,
    view, pickChange, select, showProperties, navigation: { tab, selectTab, step },
  };
}

function PlanNames({ names }: { names: [string, string] }) {
  return (
    <div className="pv-meta">
      <span className="side-badge">A</span> <b>{names[0]}</b>
      <span className="muted" aria-hidden>↔</span>
      <span className="side-badge">B</span> <b>{names[1]}</b>
    </div>
  );
}

/** Side-by-side comparison with an optional host toolbar and independent reading controls. */
export function PlanDiffViewer({
  a: planA, b: planB, diff, comparisonStatus, nameA, nameB, queryA, queryB,
  defaultLook = "diagram", defaultSync = true, onLookChange, onSyncChange,
  toolbarStart, toolbarActions, shortcuts, theme, className,
}: PlanDiffViewerProps) {
  const { t } = useViewer();
  const [look, setLook] = useState(defaultLook);
  const [sync, setSync] = useState(defaultSync);
  const { active, pickA, pickB, view, pickChange, select, showProperties, navigation } = useSelection(planA, planB, diff);
  const labelA = nameA ?? t("ui.plan_compare.plan_a");
  const labelB = nameB ?? t("ui.plan_compare.plan_b");
  const names: [string, string] = labelA === labelB ? [t("ui.plan_compare.plan_a"), t("ui.plan_compare.plan_b")] : [labelA, labelB];
  const toolbar = typeof toolbarStart === "function" ? toolbarStart(navigation) : toolbarStart;
  const pick = look === "diagram" ? showProperties : select;

  return (
    <div className={`culprit-pv pv-diff cmp ${className ?? ""}`} data-theme={theme && theme !== "system" ? theme : undefined}>
      <div className="compare-pickers">
        {toolbar ?? <PlanNames names={names} />}
        {toolbarActions && <><span className="spacer" />{toolbarActions}</>}
      </div>
      {diff ? (
        <>
          <PlanDiffVerdict a={planA} b={planB} diff={diff} names={names} />
          <PlanDiffDetails
            diff={diff} tab={navigation.tab} setTab={navigation.selectTab}
            active={active} pickChange={pickChange} pickScenario={showProperties}
            a={planA} b={planB} names={names} shortcuts={shortcuts}
            nodeA={pickA == null ? null : allNodes(planA.root).find((n) => n.id === pickA) ?? null}
            nodeB={pickB == null ? null : allNodes(planB.root).find((n) => n.id === pickB) ?? null}
          />
        </>
      ) : comparisonStatus}
      <PlanDiffSides
        a={{ name: labelA, plan: planA, query: queryA, annotations: view.a, selected: pickA, onSelect: (id) => pick({ a: id, b: null }) }}
        b={{ name: labelB, plan: planB, query: queryB, annotations: view.b, selected: pickB, onSelect: (id) => pick({ a: null, b: id }) }}
        look={look} sync={sync}
        setLook={(next) => { setLook(next); onLookChange?.(next); }}
        setSync={(next) => { setSync(next); onSyncChange?.(next); }}
      />
    </div>
  );
}
