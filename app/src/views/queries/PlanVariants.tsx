import { PlanForcingStatus } from "../../components/PlanForcingStatus";
import { InfoTip } from "../../components/ui/InfoTip";
import { TimedText } from "../../components/ui/When";
import type { Report } from "../../gen/Report";
import { count, duration } from "../../lib/format";
import { slowerPlan } from "../../lib/health";
import { key, t } from "../../lib/i18n";
import { largestKnownFirst } from "../../lib/known-order";
import { slot, withElements } from "../../lib/message-parts";
import type { PlanVariant, QueryStat } from "../../lib/report-workload";

/** A first or last seen time as recorded; sources that write no zone mean UTC. */
function recordedAt(text: string | null | undefined): string | null {
  if (!text) return null;
  return /[zZ]$|[+-]\d\d:?\d\d$/.test(text) ? text : `${text.replace(" ", "T")}Z`;
}

/** When a plan was in use: first to last seen where both are known, else when it was last seen. */
function VariantSeen({ variant }: { variant: PlanVariant }) {
  const first = recordedAt(variant.first_seen);
  const last = recordedAt(variant.last_seen);
  if (!last) return null;
  return (
    <span className="muted">
      {" · "}
      {first
        ? <TimedText message={key("ui.queries.variant_seen")} times={{ first, last }} />
        : <TimedText message={key("ui.queries.last_seen")} times={{ time: last }} />}
    </span>
  );
}

/** A plan's average run. A plan without a counted run has none, and the 0 in its place measured nothing. */
function planMean(plan: PlanVariant | undefined): number | null {
  return plan && plan.executions > 0 ? plan.mean_time_ms : null;
}

/** The plans a query used, one button each; the one that took the most time first. */
export function PlanVariants({
  report,
  query,
  planId,
  onChoose,
}: {
  report: Report;
  query: QueryStat;
  planId: string | null;
  onChoose: (id: string | null) => void;
}) {
  const variants = query.plans;
  const cachedHistory = query.plan_history?.kind === "cache";
  if (variants.length < 2 && !(cachedHistory && variants.length > 0)) return null;
  return (
    <div className="plan-variants" role="group" aria-label={t("ui.queries.plans")}>
      {cachedHistory && (
        <button type="button" className={`variant ${planId === null ? "on" : ""}`} aria-pressed={planId === null} onClick={() => onChoose(null)}>
          <span className="v-name">{t("ui.queries.current_estimate")}</span>
          <span className="v-stats">{t("ui.queries.current_estimate_detail")}</span>
        </button>
      )}
      {variants.map((v, i) => (
        <button type="button" key={v.id} className={`variant ${planId === v.id ? "on" : ""}`} aria-pressed={planId === v.id} onClick={() => onChoose(v.id)}>
          <span className="v-name">
            {t("ui.queries.plan_name", { id: v.id })}
            {i === 0 && <span className="tag">{cachedHistory ? t("ui.queries.most_retained_time") : t("ui.queries.most_time")}</span>}
            <PlanForcingStatus isForced={v.is_forced} />
          </span>
          <span className="v-stats">
            {withElements(t("ui.queries.variant_stats", { duration: slot(0), n: v.executions, runs: count(v.executions) }), [
              <b key="avg" className={slowerPlan(report, query.id, v.id) ? "slow" : ""}>{duration(planMean(v))}</b>,
            ])}
            <VariantSeen variant={v} />
          </span>
        </button>
      ))}
      {query.plan_history && (
        <InfoTip label={t("ui.queries.about_plans")} text={[query.plan_history.source.text, query.plan_history.note.text]} />
      )}
    </div>
  );
}

/** Two of a statement's plans, the comparison's baseline first. That is the faster one, so the comparison reads "the
 * slow plan does X where the fast one does Y". Without two measured averages neither is the faster one, and the plan
 * that ran most is the baseline. The first plan named wins a tie. */
export function comparisonOrder(variants: PlanVariant[], first: string, second: string): [string, string] {
  const plan = (id: string) => variants.find((v) => v.id === id);
  const [a, b] = [planMean(plan(first)), planMean(plan(second))];
  const swap = a != null && b != null ? a > b : largestKnownFirst(plan(first)?.executions, plan(second)?.executions) > 0;
  return swap ? [second, first] : [first, second];
}
