import { useViewer, type Viewer } from "./host.js";
import { allNodes } from "./plan.js";
import type { PlanDiff } from "./types.js";
import type { ViewerPlan } from "./viewer-plan.js";

function verdictText({ comparisonRatio, t }: Pick<Viewer, "comparisonRatio" | "t">, { verdict, comparable }: PlanDiff): string {
  if (!verdict) return comparable ? t("ui.plan_compare.verdict.no_costs") : t("ui.plan_compare.verdict.different_engines");
  const { outcome, by_time } = verdict, ratio = comparisonRatio(verdict.factor);
  if (outcome === "worse") return by_time ? t("ui.plan_compare.verdict.slower", { ratio }) : t("ui.plan_compare.verdict.costlier", { ratio });
  if (outcome === "better") return by_time ? t("ui.plan_compare.verdict.faster", { ratio }) : t("ui.plan_compare.verdict.cheaper", { ratio });
  return t("ui.plan_compare.verdict.same");
}

function Figure({ label, value, tone }: { label: string; value: string; tone?: string }) {
  return (
    <div className={`cmp-figure ${tone === "worse" || tone === "better" ? tone : ""}`}>
      <div className="value">{value}</div>
      <div className="label" title={label}>
        {label}
      </div>
    </div>
  );
}

export function PlanDiffVerdict({ diff, a, b, names }: {
  diff: PlanDiff;
  a: ViewerPlan;
  b: ViewerPlan;
  names: [string, string];
}) {
  const viewer = useViewer();
  const { comparisonCost, count, duration, t } = viewer;
  const outcome = diff.verdict?.outcome ?? "same";
  return (
    <section className="cmp-verdict" aria-live="polite">
      <p className="cmp-lead">
        <span className={`cmp-pill ${outcome}`}>{verdictText(viewer, diff)}</span>
        {diff.headlines[0]}
      </p>
      {diff.headlines.length > 1 && (
        <ul className="cmp-more">
          {diff.headlines.slice(1).map((h, i) => (
            <li key={i}>{h}</li>
          ))}
        </ul>
      )}
      <div className="cmp-figures">
        <Figure label={t("ui.plan_compare.figure.cost", { plan: names[0] })} value={diff.cost_a == null ? t("ui.plan_compare.unavailable") : comparisonCost(diff.cost_a)} />
        <Figure label={t("ui.plan_compare.figure.cost", { plan: names[1] })} value={diff.cost_b == null ? t("ui.plan_compare.unavailable") : comparisonCost(diff.cost_b)} tone={outcome} />
        {diff.time_a_ms != null && diff.time_b_ms != null && (
          <>
            <Figure label={t("ui.plan_compare.figure.time", { plan: names[0] })} value={duration(diff.time_a_ms)} />
            <Figure label={t("ui.plan_compare.figure.time", { plan: names[1] })} value={duration(diff.time_b_ms)} tone={outcome} />
          </>
        )}
        <Figure label={t("ui.plan_compare.figure.operators")} value={`${count(allNodes(a.root).length)} → ${count(allNodes(b.root).length)}`} />
        <Figure label={t("ui.plan_compare.figure.regions")} value={count(diff.regions.length)} />
      </div>
    </section>
  );
}
