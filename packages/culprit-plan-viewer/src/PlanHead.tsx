import { Info, TriangleAlert } from "lucide-react";
import { useEffect, useRef, type ReactNode } from "react";
import { useViewer } from "./host.js";
import { allNodes, canPlanEstimates } from "./plan.js";
import type { ViewerPlan } from "./viewer-plan.js";

/**
 * An ⓘ that opens a short note in place: how a figure was obtained, what it can't say. Keyboard and pointer open it
 * alike; Escape or a click elsewhere closes it.
 */
function InfoTip({ label, children }: { label: string; children: ReactNode }) {
  const box = useRef<HTMLDetailsElement>(null);
  useEffect(() => {
    const details = box.current;
    if (!details) return;
    const close = (event: Event) => {
      if (!details.open) return;
      if (event instanceof KeyboardEvent) {
        if (event.key !== "Escape") return;
        details.open = false;
        details.querySelector("summary")?.focus();
        return;
      }
      if (!details.contains(event.target as Node)) details.open = false;
    };
    document.addEventListener("mousedown", close);
    document.addEventListener("keydown", close);
    return () => {
      document.removeEventListener("mousedown", close);
      document.removeEventListener("keydown", close);
    };
  }, []);
  return (
    <details className="pv-info" ref={box}>
      <summary aria-label={label} title={label}>
        <Info size={13} />
      </summary>
      <div className="pv-info-pop" role="note">
        {children}
      </div>
    </details>
  );
}

/**
 * The one line above a plan: what kind of plan it is (with its caveat behind an ⓘ), how many operators and what it
 * costs, then the host's controls on the right. Without a plan (still loading, or none) it keeps the label and controls.
 */
export function PlanHead({
  plan,
  kindLabel,
  note,
  actions,
}: {
  plan?: ViewerPlan | null;
  kindLabel?: string;
  note?: string | null;
  actions?: ReactNode;
}) {
  const { cost, planKindLabel, t } = useViewer();
  const operators = plan ? allNodes(plan.root).length : 0;
  const weighed = plan != null && (canPlanEstimates(plan.engine) || plan.kind === "actual");
  const label = kindLabel ?? (plan ? planKindLabel(plan) : "");
  return (
    <div className="culprit-pv pv-head">
      <span className="pv-kind">
        <span className="pv-kind-label">{label}</span>
        {note && (
          <InfoTip label={t("ui.plan_surface.about_plan")}>
            <p>{note}</p>
          </InfoTip>
        )}
      </span>
      {plan && (
        <span className="pv-facts">
          {t("ui.common.plan_operators", { count: operators })}
          {weighed && ` · ${plan.facts.estimated_cost_unavailable ? t("ui.common.plan_cost_unavailable") : t("ui.common.plan_cost", { cost: cost(plan.total_cost || plan.root.subtree_cost) })}`}
        </span>
      )}
      {plan && plan.warnings.length > 0 && (
        <span className="warn-chip">
          <TriangleAlert size={11} /> {t("ui.plan_diagram.plan_warnings", { count: plan.warnings.length })}
        </span>
      )}
      <span className="spacer" />
      {actions && <span className="pv-head-actions">{actions}</span>}
    </div>
  );
}
