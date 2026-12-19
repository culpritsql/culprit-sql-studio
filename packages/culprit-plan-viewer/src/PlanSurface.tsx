import { Database, FileCode, ListTree, Network, TableProperties } from "lucide-react";
import { useMemo, useState, type ReactNode } from "react";
import { key } from "./messages.js";
import { PlanStorage, PlanTypeSchema } from "./engines/panels.js";
import { useViewer } from "./host.js";
import { allNodes, canPlanEstimates, genericPlanContextKey, insightsByNode, type PlanInput, type PlanQueryIdentity } from "./plan.js";
import { remember, rememberedChoice, tabListKeys } from "./interactions.js";
import { NodeDetails } from "./NodeDetails.js";
import { PlanDiagram } from "./PlanDiagram.js";
import { PlanHead } from "./PlanHead.js";
import { PlanInsights } from "./PlanInsights.js";
import { PlanObjects } from "./PlanObjects.js";
import { PlanOperations } from "./PlanOperations.js";
import { PlanRaw } from "./PlanRaw.js";
import { PlanView } from "./PlanView.js";
import type { Plan } from "./types.js";

export type PlanLook = "diagram" | "tree" | "operations" | "objects" | "raw";

const LOOK_KEY = "culprit.plan.look";
const ALL_LOOKS: readonly PlanLook[] = ["diagram", "tree", "operations", "objects", "raw"];

export function rememberedLook(): PlanLook {
  return rememberedChoice<PlanLook>(LOOK_KEY, "diagram", ALL_LOOKS);
}

export function rememberLook(look: PlanLook): void {
  remember(LOOK_KEY, look);
}

const LOOKS: { look: PlanLook; label: string; icon: typeof Network; hint: string }[] = [
  { look: "diagram", label: key("ui.plan_surface.diagram"), icon: Network, hint: key("ui.plan_surface.diagram_hint") },
  { look: "tree", label: key("ui.plan_surface.tree"), icon: ListTree, hint: key("ui.plan_surface.tree_hint") },
  { look: "operations", label: key("ui.plan_surface.operations"), icon: TableProperties, hint: key("ui.plan_surface.operations_hint") },
  { look: "objects", label: key("ui.plan_surface.objects"), icon: Database, hint: key("ui.plan_surface.objects_hint") },
  { look: "raw", label: key("ui.plan_surface.raw"), icon: FileCode, hint: key("ui.plan_surface.raw_hint") },
];

/** Diagram · Tree · Operations · Tables · Raw. */
export function LookToggle({
  look,
  onChange,
  hasRaw = true,
}: {
  look: PlanLook;
  onChange: (look: PlanLook) => void;
  hasRaw?: boolean;
}) {
  const { t } = useViewer();
  const visibleLooks = hasRaw ? LOOKS : LOOKS.filter((item) => item.look !== "raw");
  return (
    <span className="seg look-toggle" role="tablist" aria-label={t("ui.plan_surface.label")} onKeyDown={tabListKeys}>
      {visibleLooks.map((l) => {
        const Icon = l.icon;
        return (
          <button
            type="button"
            key={l.look}
            role="tab"
            aria-selected={look === l.look}
            tabIndex={look === l.look ? 0 : -1}
            className={look === l.look ? "on" : ""}
            title={t(l.hint)}
            onClick={() => onChange(l.look)}
          >
            <Icon size={12} />
            {t(l.label)}
          </button>
        );
      })}
    </span>
  );
}

/**
 * A plan with everything Culprit knows about it: one header line (kind, operators, cost; the host's controls on the
 * right), the insights as a strip that opens into their fixes, then the plan in the chosen view. Picking an insight
 * selects its operator in whichever view is showing, and back.
 */
export function PlanSurface({
  plan: inputPlan,
  query,
  focus,
  look,
  onLookChange,
  badge,
  actions,
  kindLabel,
}: {
  plan: PlanInput;
  query?: PlanQueryIdentity | null;
  focus?: number | null;
  look: PlanLook;
  onLookChange?: (look: PlanLook) => void;
  badge?: string;
  /** Controls at the end of the header line (the view switch, a menu). */
  actions?: ReactNode;
  /** The header's name for this plan, where the host knows better than its kind ("Last run"). */
  kindLabel?: string;
}) {
  const { t } = useViewer();
  const plan = inputPlan as Plan;
  const [selected, setSelected] = useState<number | null>(null);
  // The plan's caveats belong to its kind: an ⓘ beside the label rather than a paragraph above the plan.
  const note = plan.insights?.note
    ?? (plan.kind === "generic"
      ? [t("ui.plan_surface.generic"), t(genericPlanContextKey(plan.engine)), t("ui.plan_surface.generic_history")].filter(Boolean).join(" ")
      : null);
  return (
    <div className="culprit-pv plan-surface">
      <PlanHead
        plan={plan}
        kindLabel={kindLabel}
        note={note}
        actions={(actions || onLookChange) && (
          <>
            {actions}
            {onLookChange && <LookToggle look={look} onChange={onLookChange} hasRaw={Boolean(plan.raw)} />}
          </>
        )}
      />
      {plan.facts.constants_redacted && <p className="notice">{t("ui.plan_surface.redacted")}</p>}
      <PlanInsights plan={plan} selectedNode={selected} onSelectNode={setSelected} />
      <PlanStorage plan={plan} />
      <PlanTypeSchema plan={plan} />
      {look === "diagram" && <PlanDiagram plan={plan} query={query} focus={focus} selectedId={selected} onSelect={setSelected} badge={badge} showHeader={false} />}
      {look === "tree" && <PlanView plan={plan} query={query} focus={focus} selectedId={selected} onSelect={setSelected} header="search" />}
      {look === "operations" && <OperationsPanel plan={plan} query={query} focus={focus} selected={selected ?? focus ?? null} onSelect={setSelected} />}
      {look === "objects" && <ObjectsPanel plan={plan} query={query} focus={focus} selected={selected ?? focus ?? null} onSelect={setSelected} />}
      {look === "raw" && <PlanRaw plan={plan} />}
    </div>
  );
}

function OperationsPanel({
  plan,
  query,
  focus,
  selected,
  onSelect,
}: {
  plan: Plan;
  query?: PlanQueryIdentity | null;
  focus?: number | null;
  selected: number | null;
  onSelect: (id: number) => void;
}) {
  const { findingNoShareReason, noShareReason, planShares } = useViewer();
  const shares = useMemo(() => planShares(plan, query), [plan, query, planShares]);
  const nodes = useMemo(() => allNodes(plan.root), [plan]);
  const flagged = useMemo(() => insightsByNode(plan), [plan]);
  const shareOf = (id: number) => shares.stated.get(id) ?? null;
  const start = shares.hottest ?? plan.root;
  const current = nodes.find((n) => n.id === (selected ?? start.id)) ?? null;
  return (
    <div className="plan">
      <PlanOperations plan={plan} query={query} focus={focus} selectedId={current?.id ?? null} onSelect={onSelect} />
      {current && (
        <NodeDetails
          plan={plan}
          estimates={canPlanEstimates(plan.engine)}
          actual={plan.kind === "actual"}
          node={current}
          share={shareOf(current.id)}
          subtreeShare={shares.statedSubtree.get(current.id) ?? null}
          noShare={shares.basis === "cost" ? (current.id === focus ? findingNoShareReason(plan, current, query) : noShareReason(plan, current, query)) : null}
          insights={flagged.get(current.id)}
        />
      )}
    </div>
  );
}

function ObjectsPanel({
  plan,
  query,
  focus,
  selected,
  onSelect,
}: {
  plan: Plan;
  query?: PlanQueryIdentity | null;
  focus?: number | null;
  selected: number | null;
  onSelect: (id: number) => void;
}) {
  const { findingNoShareReason, noShareReason, planShares } = useViewer();
  const shares = useMemo(() => planShares(plan, query), [plan, query, planShares]);
  const nodes = useMemo(() => allNodes(plan.root), [plan]);
  const flagged = useMemo(() => insightsByNode(plan), [plan]);
  const shareOf = (id: number) => shares.stated.get(id) ?? null;
  const firstWithObject = nodes.find((n) => n.object != null) ?? shares.hottest ?? plan.root;
  const current = nodes.find((n) => n.id === (selected ?? firstWithObject.id)) ?? null;
  return (
    <div className="plan">
      <PlanObjects plan={plan} query={query} selectedId={current?.id ?? null} onSelect={onSelect} />
      {current && (
        <NodeDetails
          plan={plan}
          estimates={canPlanEstimates(plan.engine)}
          actual={plan.kind === "actual"}
          node={current}
          share={shareOf(current.id)}
          subtreeShare={shares.statedSubtree.get(current.id) ?? null}
          noShare={shares.basis === "cost" ? (current.id === focus ? findingNoShareReason(plan, current, query) : noShareReason(plan, current, query)) : null}
          insights={flagged.get(current.id)}
        />
      )}
    </div>
  );
}
