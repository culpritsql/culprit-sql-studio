import { useViewer, type Viewer } from "./host.js";
import { allNodes } from "./plan.js";
import type { PlanDiff } from "./types.js";
import type { ViewerPlan } from "./viewer-plan.js";

function verdict({ comparisonRatio, t }: Pick<Viewer, "comparisonRatio" | "t">, diff: PlanDiff): { tone: "worse" | "better" | "same"; text: string } {
  const timed = diff.time_a_ms != null && diff.time_b_ms != null && diff.time_a_ms > 0 && diff.time_b_ms > 0;
  const r = timed ? diff.time_b_ms! / diff.time_a_ms! : diff.cost_ratio;
  if (r == null) return { tone: "same", text: diff.comparable ? t("ui.plan_compare.verdict.no_costs") : t("ui.plan_compare.verdict.different_engines") };
  if (r >= 1.25) return { tone: "worse", text: timed ? t("ui.plan_compare.verdict.slower", { ratio: comparisonRatio(r) }) : t("ui.plan_compare.verdict.costlier", { ratio: comparisonRatio(r) }) };
  if (r <= 0.8) return { tone: "better", text: timed ? t("ui.plan_compare.verdict.faster", { ratio: comparisonRatio(1 / r) }) : t("ui.plan_compare.verdict.cheaper", { ratio: comparisonRatio(1 / r) }) };
  return { tone: "same", text: t("ui.plan_compare.verdict.same") };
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
  const v = verdict(viewer, diff);
  return (
    <section className="cmp-verdict" aria-live="polite">
      <p className="cmp-lead">
        <span className={`cmp-pill ${v.tone}`}>{v.text}</span>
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
        <Figure label={t("ui.plan_compare.figure.cost", { plan: names[1] })} value={diff.cost_b == null ? t("ui.plan_compare.unavailable") : comparisonCost(diff.cost_b)} tone={v.tone} />
        {diff.time_a_ms != null && diff.time_b_ms != null && (
          <>
            <Figure label={t("ui.plan_compare.figure.time", { plan: names[0] })} value={duration(diff.time_a_ms)} />
            <Figure label={t("ui.plan_compare.figure.time", { plan: names[1] })} value={duration(diff.time_b_ms)} tone={v.tone} />
          </>
        )}
        <Figure label={t("ui.plan_compare.figure.operators")} value={`${count(allNodes(a.root).length)} → ${count(allNodes(b.root).length)}`} />
        <Figure label={t("ui.plan_compare.figure.regions")} value={count(diff.regions.length)} />
      </div>
    </section>
  );
}
