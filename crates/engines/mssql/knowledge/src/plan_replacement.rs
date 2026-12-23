//! Distinguish a replacement from plans that ran side by side or have insufficient observations.
use culprit_check_kit::evidence::requirements::EvidencePlanVariant;
use culprit_model::coverage::{SourceOutcome, SourceState, same_source, source_problem};
use culprit_model::reports::digest::PlanBaseline;
use culprit_model::workload::{PlanVariant, Workload};
use culprit_model::{PLAN_VARIANT_MIN_RUNS, WorkloadKind, format, t};

/// The faster plan is the baseline only over this many runs, the bar `regression` sets for one: five quick runs in nine
/// minutes are a moment, not how the query ran.
const BASELINE_MIN_RUNS: f64 = 20.0;
/// A slower plan does more work per run than the one before by this factor, in CPU or in reads, where the source keeps
/// them per plan: otherwise its runs only waited longer (blocking, load, a busier time of day), which a plan change
/// doesn't explain and forcing the old plan doesn't fix.
const MORE_WORK: f64 = 1.5;
const SLOWDOWN_FACTOR: f64 = 2.0;
const MIN_EXTRA_MS: f64 = 5.0;

fn slower_than_baseline(current_ms: f64, baseline_ms: f64) -> bool {
    current_ms >= baseline_ms * SLOWDOWN_FACTOR && current_ms - baseline_ms >= MIN_EXTRA_MS
}

/// Whether `latest` does more work per run than `best`: `None` when the source doesn't keep it per plan.
fn does_more_work<R>(best: &PlanVariant<R>, latest: &PlanVariant<R>) -> Option<bool> {
    let per_run = |total: Option<f64>, p: &PlanVariant<R>| total.map(|t| t / p.executions.max(1.0));
    let cpu = per_run(latest.cpu_time_ms, latest).zip(per_run(best.cpu_time_ms, best));
    let reads = per_run(latest.logical_reads, latest).zip(per_run(best.logical_reads, best));
    if cpu.is_none() && reads.is_none() {
        return None;
    }
    let worse = |(now, then): (f64, f64)| now >= then.max(0.001) * MORE_WORK;
    Some(cpu.is_some_and(worse) || reads.is_some_and(worse))
}

/// The plan a query runs with now, much slower than one it ran with before and stopped using. Both claims need times:
/// the fast plan's last run comes before the slow plan's first, and no other plan ran alongside the slow one (plans
/// used side by side for different values are parameter sensitivity, not a plan that changed).
pub fn replaced_plan<R>(plans: &[PlanVariant<R>]) -> Option<(&PlanVariant<R>, &PlanVariant<R>)> {
    let measured: Vec<_> = plans
        .iter()
        .filter(|plan| plan.executions >= PLAN_VARIANT_MIN_RUNS)
        .map(|plan| Some((plan, plan.measured_span()?)))
        .collect::<Option<_>>()?;
    let latest_position = measured
        .iter()
        .enumerate()
        .max_by(|a, b| {
            let (_, (_, a)) = a.1;
            let (_, (_, b)) = b.1;
            a.total_cmp(b)
        })?
        .0;
    let (latest, (latest_first, latest_last)) = measured[latest_position];
    if latest.is_forced != Some(false)
        || latest.id.is_empty()
        || measured.iter().enumerate().any(|(i, (plan, (first, last)))| {
            i != latest_position && (plan.id == latest.id || (*first <= latest_last && latest_first <= *last))
        })
    {
        return None;
    }
    let best = measured
        .into_iter()
        .filter(|(plan, (_, last))| *last < latest_first && plan.executions >= BASELINE_MIN_RUNS)
        .map(|(plan, _)| plan)
        .min_by(|a, b| a.mean_time_ms.total_cmp(&b.mean_time_ms))?;
    (!best.id.is_empty()
        && best.is_forced == Some(false)
        && slower_than_baseline(latest.mean_time_ms, best.mean_time_ms)
        && does_more_work(best, latest) != Some(false))
    .then_some((best, latest))
}

/// A retained baseline can be compared to one recent plan, even when the original has left the selected window.
pub fn recovery_problem<P, C, R, W>(
    baseline: &PlanBaseline,
    workload: Option<&Workload<P, C, PlanVariant<R>, W>>,
    sources: &[SourceOutcome],
) -> Option<String> {
    let unknown = || Some(t!("model.absence.plan_recovery_unproven"));
    let Some(workload) = workload.filter(|w| w.kind() == Some(WorkloadKind::IntervalHistory)) else {
        return unknown();
    };
    let source = crate::query_store::QUERY_STORE.name;
    if let Some(reason) = source_problem(sources, &[source]) {
        return Some(reason);
    }
    let mut reads = sources.iter().filter(|s| same_source(s.source.as_str(), source));
    if reads.next().is_none_or(|s| s.state != SourceState::Collected) || reads.next().is_some() {
        return unknown();
    }
    let mut matching = workload.queries.iter().filter(|q| q.id == baseline.query);
    let Some(query) = matching.next().filter(|_| matching.next().is_none()) else { return unknown() };
    let Some((start, end)) = workload
        .window_start
        .as_deref()
        .and_then(format::epoch_seconds)
        .zip(workload.window_end.as_deref().and_then(format::epoch_seconds))
    else {
        return unknown();
    };
    let Some(observed) = format::epoch_seconds(&baseline.observed_until) else { return unknown() };
    if !baseline.mean_ms.is_finite() || baseline.mean_ms < 0.0 || query.workload_plans().is_empty() {
        return unknown();
    }
    let recovered = query.workload_plans().iter().all(|plan| {
        plan.measured_span().is_some_and(|(first, last)| first > observed && first >= start && last <= end)
            && !slower_than_baseline(plan.mean_time_ms, baseline.mean_ms)
    });
    if recovered { None } else { unknown() }
}

#[cfg(test)]
mod tests;
