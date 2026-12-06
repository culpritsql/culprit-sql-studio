use culprit_model::{
    WorkloadKind,
    format::epoch_seconds,
    workload::{QueryStat, Workload},
};

use super::{SECONDS_PER_HOUR, silent_long_enough};

/// What the observed cadence allows a check to advise about the next representative lock wait.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockAdvice {
    RanOnce,
    Stopped { rare: bool },
    Live,
    Log,
}

pub fn lock_advice<P, C, V, W, T>(
    workload: Option<&Workload<P, C, V, W, T>>,
    query: &QueryStat<P, C, V, W, T>,
    complete: bool,
    waits: Option<f64>,
) -> LockAdvice {
    if ran_once(query) {
        return LockAdvice::RanOnce;
    }
    let rare = workload
        .and_then(Workload::measurement_hours)
        .is_some_and(|hours| hours > 0.0 && waits.unwrap_or(query.executions).ceil() / hours < 1.0);
    if workload.is_some_and(|workload| query_stopped(workload, query, complete).is_some()) {
        LockAdvice::Stopped { rare }
    } else if rare {
        LockAdvice::Log
    } else {
        LockAdvice::Live
    }
}

/// A single run has no cadence. It cannot establish that a statement stopped.
pub fn ran_once<P, C, V, W, T>(query: &QueryStat<P, C, V, W, T>) -> bool {
    query.executions <= 1.0
}

pub fn query_is_history<P, C, V, W, T>(
    workload: &Workload<P, C, V, W, T>,
    query: &QueryStat<P, C, V, W, T>,
    complete: bool,
) -> bool {
    ran_once(query) || query_stopped(workload, query, complete).is_some()
}

pub fn all_stopped<P, C, V, W, T>(
    workload: &Workload<P, C, V, W, T>,
    queries: &[&QueryStat<P, C, V, W, T>],
    complete: bool,
) -> bool {
    !queries.is_empty() && queries.iter().all(|query| query_stopped(workload, query, complete).is_some())
}

/// Silence establishes a stopped query only in a complete population and beyond its observed cadence.
/// A slow-only log cannot establish whether the same query still runs quickly.
pub fn query_stopped<'q, P, C, V, W, T>(
    workload: &Workload<P, C, V, W, T>,
    query: &'q QueryStat<P, C, V, W, T>,
    complete: bool,
) -> Option<(f64, &'q str)> {
    const QUIET_INTERVALS: f64 = 20.0;
    const MIN_BUCKET_SECONDS: f64 = 900.0;
    // Allow nightly work enough time to return after a burst inside the window.
    const DAILY_SECONDS: f64 = 26.0 * SECONDS_PER_HOUR;
    if !complete || ran_once(query) || workload.kind() == Some(WorkloadKind::SlowLog) {
        return None;
    }
    let end = epoch_seconds(workload.window_end.as_deref()?)?;
    let span = workload.measurement_hours()? * SECONDS_PER_HOUR;
    let last_text = query.last_seen.as_deref()?;
    let last = epoch_seconds(last_text)?;
    let first = query.first_seen.as_deref().and_then(epoch_seconds).unwrap_or(end - span);
    let silence = end - last;
    let interval = (last - first).max(1.0) / query.executions.max(1.0);
    if !silent_long_enough(silence) || silence < interval * QUIET_INTERVALS {
        return None;
    }
    let bucket = bucket_width(workload).unwrap_or(MIN_BUCKET_SECONDS).max(MIN_BUCKET_SECONDS);
    let began_inside = first > end - span + bucket;
    if began_inside && last - first < span * 0.5 && silence < DAILY_SECONDS {
        return None;
    }
    if longest_return(workload, query).is_some_and(|gap| silence <= gap) {
        return None;
    }
    Some((silence, last_text))
}

fn bucket_width<P, C, V, W, T>(workload: &Workload<P, C, V, W, T>) -> Option<f64> {
    let timeline = workload.timeline.as_ref()?;
    let width = epoch_seconds(timeline.starts.get(1)?)? - epoch_seconds(timeline.starts.first()?)?;
    (width > 0.0).then_some(width)
}

/// Include the two partially observed buckets around a gap. A missing bucket breaks the interval.
fn longest_return<P, C, V, W, T>(workload: &Workload<P, C, V, W, T>, query: &QueryStat<P, C, V, W, T>) -> Option<f64> {
    let width = bucket_width(workload)?;
    let mut last_active = None;
    let mut longest_empty = 0;
    for (i, sample) in query.trend.as_ref()?.executions.iter().enumerate() {
        match sample {
            Some(runs) if *runs > 0.0 => {
                if let Some(last) = last_active {
                    longest_empty = longest_empty.max(i - last - 1);
                }
                last_active = Some(i);
            }
            None => last_active = None,
            _ => {}
        }
    }
    (longest_empty > 0).then(|| (longest_empty + 2) as f64 * width)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn lock_advice_preserves_one_run_and_requires_complete_evidence_for_stopped() {
        let mut query: QueryStat = serde_json::from_value(json!({
            "id": "orders",
            "text": "SELECT order_id FROM orders",
            "executions": 1.0,
            "total_time_ms": 100.0,
            "mean_time_ms": 100.0,
            "first_seen": "2026-03-01T10:00:00Z",
            "last_seen": "2026-03-01T11:00:00Z",
            "plans": [],
            "waits": []
        }))
        .unwrap();
        let workload: Workload = serde_json::from_value(json!({
            "source": "fixture",
            "kind": "query-store",
            "windowed": true,
            "window_hours": 72.0,
            "window_end": "2026-03-04T10:00:00Z",
            "query_count": 1.0,
            "total_time_ms": 100.0,
            "total_executions": 100.0,
            "queries": []
        }))
        .unwrap();

        assert_eq!(lock_advice(Some(&workload), &query, true, None), LockAdvice::RanOnce);
        query.executions = 100.0;
        assert_eq!(lock_advice(Some(&workload), &query, true, None), LockAdvice::Stopped { rare: false });
        assert_eq!(lock_advice(Some(&workload), &query, true, Some(1.0)), LockAdvice::Stopped { rare: true });
        assert_eq!(lock_advice(Some(&workload), &query, false, None), LockAdvice::Live);
        assert_eq!(lock_advice(Some(&workload), &query, false, Some(1.0)), LockAdvice::Log);
    }
}
