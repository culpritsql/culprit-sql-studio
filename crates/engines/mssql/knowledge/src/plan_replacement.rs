//! Distinguish a replacement from plans that ran side by side or have insufficient observations.
use culprit_model::format;

#[derive(Clone, Copy)]
pub struct PlanRun<'a> {
    pub executions: f64,
    pub cpu_time_ms: Option<f64>,
    pub logical_reads: Option<f64>,
    pub first_seen: Option<&'a str>,
    pub last_seen: Option<&'a str>,
    pub is_forced: Option<bool>,
    pub mean_time_ms: f64,
}

/// The faster plan is the baseline only over this many runs, the bar `regression` sets for one: five quick runs in nine
/// minutes are a moment, not how the query ran.
const BASELINE_MIN_RUNS: f64 = 20.0;
/// A slower plan does more work per run than the one before by this factor, in CPU or in reads, where the source keeps
/// them per plan: otherwise its runs only waited longer (blocking, load, a busier time of day), which a plan change
/// doesn't explain and forcing the old plan doesn't fix.
const MORE_WORK: f64 = 1.5;

/// Whether `latest` does more work per run than `best`: `None` when the source doesn't keep it per plan.
pub fn does_more_work(best: PlanRun<'_>, latest: PlanRun<'_>) -> Option<bool> {
    let per_run = |total: Option<f64>, p: PlanRun<'_>| total.map(|t| t / p.executions.max(1.0));
    let cpu = per_run(latest.cpu_time_ms, latest).zip(per_run(best.cpu_time_ms, best));
    let reads = per_run(latest.logical_reads, latest).zip(per_run(best.logical_reads, best));
    if cpu.is_none() && reads.is_none() {
        return None;
    }
    let worse = |(now, then): (f64, f64)| now >= then.max(0.001) * MORE_WORK;
    Some(cpu.is_some_and(worse) || reads.is_some_and(worse))
}

/// When a plan ran, from its first to its last run (epoch seconds).
pub fn plan_span(p: PlanRun<'_>) -> Option<(f64, f64)> {
    Some((format::epoch_seconds(p.first_seen?)?, format::epoch_seconds(p.last_seen?)?))
}

/// The plan a query runs with now, much slower than one it ran with before and stopped using. Both claims need times:
/// the fast plan's last run comes before the slow plan's first, and no other plan ran alongside the slow one (plans
/// used side by side for different values are parameter sensitivity, not a plan that changed).
pub fn replaced_plan<'a, T>(
    plans: &'a [T],
    minimum_runs: f64,
    reading: impl Fn(&'a T) -> PlanRun<'a>,
) -> Option<(&'a T, &'a T)> {
    let usable: Vec<_> =
        plans.iter().map(|plan| (plan, reading(plan))).filter(|(_, row)| row.executions >= minimum_runs).collect();
    if usable.len() < 2 {
        return None;
    }
    let spans: Vec<(f64, f64)> = usable.iter().map(|(_, row)| plan_span(*row)).collect::<Option<_>>()?;
    let (latest_at, (latest_first, latest_last)) =
        spans.iter().copied().enumerate().max_by(|a, b| a.1.1.total_cmp(&b.1.1))?;
    let (latest_plan, latest) = usable[latest_at];
    let overlaps = spans
        .iter()
        .enumerate()
        .any(|(i, (first, last))| i != latest_at && *first <= latest_last && latest_first <= *last);
    if overlaps || latest.is_forced != Some(false) {
        return None;
    }
    let (best_plan, best) = usable
        .into_iter()
        .zip(&spans)
        .filter(|((_, row), (_, last))| *last < latest_first && row.executions >= BASELINE_MIN_RUNS)
        .map(|(value, _)| value)
        .min_by(|(_, a), (_, b)| a.mean_time_ms.total_cmp(&b.mean_time_ms))?;
    (best.is_forced == Some(false)
        && latest.mean_time_ms >= best.mean_time_ms * 2.0
        && latest.mean_time_ms - best.mean_time_ms >= 5.0
        && does_more_work(best, latest) != Some(false))
    .then_some((best_plan, latest_plan))
}
