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

pub fn lock_advice<P, C, V, W>(
    workload: Option<&Workload<P, C, V, W>>,
    query: &QueryStat<P, C, V, W>,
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
pub fn ran_once<P, C, V, W>(query: &QueryStat<P, C, V, W>) -> bool {
    query.executions <= 1.0
}

pub fn query_is_history<P, C, V, W>(
    workload: Option<&Workload<P, C, V, W>>,
    query: &QueryStat<P, C, V, W>,
    complete: bool,
) -> bool {
    ran_once(query) || workload.is_some_and(|w| query_stopped(w, query, complete).is_some())
}

pub fn all_stopped<P, C, V, W>(
    workload: &Workload<P, C, V, W>,
    queries: &[&QueryStat<P, C, V, W>],
    complete: bool,
) -> bool {
    shared_silence(workload, queries, complete).is_some_and(|(seconds, _)| silent_long_enough(seconds))
}

/// Silence establishes a stopped query only in a complete population and beyond its observed cadence.
/// A slow-only log cannot establish whether the same query still runs quickly.
pub fn query_stopped<'q, P, C, V, W>(
    workload: &Workload<P, C, V, W>,
    query: &'q QueryStat<P, C, V, W>,
    complete: bool,
) -> Option<(f64, &'q str)> {
    query_quiet(workload, query, complete).filter(|(seconds, _)| silent_long_enough(*seconds))
}

/// The shared quiet period begins at the most recent run. Any unproven silence
/// keeps the whole group current.
pub fn shared_silence<'q, P, C, V, W>(
    workload: &Workload<P, C, V, W>,
    queries: &[&'q QueryStat<P, C, V, W>],
    complete: bool,
) -> Option<(f64, &'q str)> {
    let (&first, rest) = queries.split_first()?;
    let mut shortest = query_quiet(workload, first, complete)?;
    for &query in rest {
        let silence = query_quiet(workload, query, complete)?;
        if silence.0 < shortest.0 {
            shortest = silence;
        }
    }
    Some(shortest)
}

/// A quiet period requires at least one hour and twenty normal query intervals.
fn query_quiet<'q, P, C, V, W>(
    workload: &Workload<P, C, V, W>,
    query: &'q QueryStat<P, C, V, W>,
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
    if !silence.is_finite() || silence < SECONDS_PER_HOUR || silence < interval * QUIET_INTERVALS {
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

/// Whether a statement's last run is only the oldest of Culprit's scans that tracked it.
pub fn last_ran_by_first_scan<P, C, V, W>(workload: &Workload<P, C, V, W>, last: &str) -> bool {
    let first = workload.timeline.as_ref().and_then(|t| t.starts.first()).and_then(|s| epoch_seconds(s));
    !workload.is_windowed() && first.zip(epoch_seconds(last)).is_some_and(|(first, last)| (first - last).abs() < 1.0)
}

fn bucket_width<P, C, V, W>(workload: &Workload<P, C, V, W>) -> Option<f64> {
    let timeline = workload.timeline.as_ref()?;
    let width = epoch_seconds(timeline.starts.get(1)?)? - epoch_seconds(timeline.starts.first()?)?;
    (width > 0.0).then_some(width)
}

/// Include the two partially observed buckets around a gap. A missing bucket breaks the interval.
fn longest_return<P, C, V, W>(workload: &Workload<P, C, V, W>, query: &QueryStat<P, C, V, W>) -> Option<f64> {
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

    fn workload_and_query() -> (Workload, QueryStat) {
        let query: QueryStat = serde_json::from_value(json!({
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

        (workload, query)
    }

    #[test]
    fn the_shortest_proven_silence_distinguishes_a_quiet_hour_from_stopped_work() {
        let (workload, mut stopped) = workload_and_query();
        stopped.executions = 10_000.0;
        stopped.last_seen = Some("2026-03-03T14:00:00Z".into());
        let mut recent = stopped.clone();
        recent.last_seen = Some("2026-03-04T09:00:00Z".into());
        let queries = [&stopped, &recent];
        assert!(all_stopped(&workload, &[&stopped], true));
        assert_eq!(shared_silence(&workload, &queries, true), Some((3600.0, "2026-03-04T09:00:00Z")));
        assert!(!all_stopped(&workload, &queries, true));
        assert!(shared_silence(&workload, &queries, false).is_none());
        assert!(shared_silence(&workload, &[], true).is_none());
        recent.last_seen = Some("2026-03-04T09:00:01Z".into());
        assert!(shared_silence(&workload, &[&recent, &stopped], true).is_none());
        recent.last_seen = Some("2026-03-03T14:00:01Z".into());
        assert!(!all_stopped(&workload, &[&recent, &stopped], true));
        recent.executions = 1.0;
        assert!(shared_silence(&workload, &[&stopped, &recent], true).is_none());
    }

    #[test]
    fn only_observed_empty_buckets_extend_a_return_interval() {
        let (mut workload, mut query) = workload_and_query();
        workload.timeline = Some(culprit_model::workload::Timeline {
            starts: vec!["2026-03-01T10:00:00Z".into(), "2026-03-01T11:00:00Z".into()],
            ..Default::default()
        });
        query.trend = Some(culprit_model::workload::QueryTrend {
            executions: vec![Some(1.0), None, Some(0.0), Some(1.0)],
            time_ms: vec![],
            ..Default::default()
        });
        assert_eq!(longest_return(&workload, &query), None);
        query.trend.as_mut().unwrap().executions[1] = Some(0.0);
        assert_eq!(longest_return(&workload, &query), Some(4.0 * SECONDS_PER_HOUR));
    }

    #[test]
    fn lock_advice_preserves_one_run_and_requires_complete_evidence_for_stopped() {
        let (workload, mut query) = workload_and_query();
        assert_eq!(lock_advice(Some(&workload), &query, true, None), LockAdvice::RanOnce);
        query.executions = 100.0;
        assert_eq!(lock_advice(Some(&workload), &query, true, None), LockAdvice::Stopped { rare: false });
        assert_eq!(lock_advice(Some(&workload), &query, true, Some(1.0)), LockAdvice::Stopped { rare: true });
        assert_eq!(lock_advice(Some(&workload), &query, false, None), LockAdvice::Live);
        assert_eq!(lock_advice(Some(&workload), &query, false, Some(1.0)), LockAdvice::Log);
    }
}
