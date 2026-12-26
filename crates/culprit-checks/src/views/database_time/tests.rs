use crate::views::{dashboard::database_time::trend, digest::day_over_day};
use culprit_model::{
    format,
    workload::{Timeline, Workload},
};

pub(in crate::views) fn workload(minutes: usize, times: &[Option<f64>]) -> Workload {
    let at = |i| format::iso_from_epoch((i * minutes * 60) as f64);
    let count = times.len();
    let executions: Vec<_> = times.iter().map(|time| time.map(|ms| if ms > 0.0 { 1.0 } else { 0.0 })).collect();
    Workload {
        population: None,
        population_catalog: None,
        source: "stats".into(),
        kind: None,
        windowed: true,
        log: None,
        window_start: Some(at(0)),
        window_end: Some(at(count)),
        window_hours: Some((minutes * count) as f64 / 60.0),
        total_time_ms: times.iter().flatten().sum(),
        total_cpu_ms: None,
        recorded_totals: None,
        contributors: None,
        total_executions: executions.iter().flatten().sum(),
        query_count: 0.0,
        queries: Vec::new(),
        timeline: Some(Timeline {
            starts: (0..count).map(at).collect(),
            end: at(count),
            time_ms: times.to_vec(),
            executions,
            ..Default::default()
        }),
        untracked_time_ms: None,
        hourly_time_ms: None,
        min_logged_ms: None,
        history_inputs: Vec::new(),
        counter_set: None,
        eviction_rounds: None,
        source_label: None,
    }
}

#[test]
fn an_internal_gap_removes_its_duration_while_an_observed_zero_counts() {
    let minute = Some(60_000.0);
    for (reading, hours, ratio) in [(None, 2.0, 1.0), (Some(0.0), 6.0, 3.0)] {
        let w = workload(60, &[minute, reading, reading, reading, reading, minute, minute, minute]);
        let comparison = trend(&w).unwrap();
        assert_eq!(comparison.baseline_hours, hours);
        assert_eq!(comparison.recent_hours, 2.0);
        assert_eq!(comparison.ratio, ratio);
    }
}

#[test]
fn an_unmeasured_recent_period_cannot_establish_improvement() {
    let mut w = workload(60, &[Some(60_000.0); 4]);
    w.timeline.as_mut().unwrap().time_ms[3] = Some(0.0);
    assert_eq!(trend(&w).unwrap().ratio, 0.0);
    for time in [None, Some(-1.0), Some(f64::NAN), Some(f64::INFINITY)] {
        w.timeline.as_mut().unwrap().time_ms[3] = time;
        assert!(trend(&w).is_none());
    }
    assert!(trend(&workload(60, &[None; 4])).is_none());
}

#[test]
fn each_side_needs_an_hour_of_observed_time_even_in_a_longer_window() {
    let times = [Some(500.0), Some(500.0), Some(500.0), Some(3_000.0)];
    assert!(trend(&workload(59, &times)).is_none());
    assert!(trend(&workload(60, &times)).unwrap().material());
    let mut w = workload(30, &[Some(1_000.0); 8]);
    assert!(trend(&w).is_some());
    w.timeline.as_mut().unwrap().executions[6] = None;
    assert!(trend(&w).is_none());
}

#[test]
fn a_partial_bucket_across_the_cut_contributes_to_neither_rate() {
    let mut w = workload(60, &[Some(2_000.0); 10]);
    w.timeline.as_mut().unwrap().unknown = Some((0..10).map(|i| i == 7).collect());
    let comparison = trend(&w).unwrap();
    assert_eq!(comparison.ratio, 1.0);
    assert_eq!(comparison.baseline_hours, 7.0);
    assert_eq!(comparison.recent_hours, 2.0);
}

#[test]
fn digest_total_requires_complete_buckets_in_that_day_only() {
    let mut w = workload(24 * 60, &[Some(1_000.0), Some(0.0)]);
    assert_eq!(day_over_day(&w).unwrap().last_ms, 0.0);
    w.timeline.as_mut().unwrap().time_ms[0] = None;
    assert_eq!(day_over_day(&w).unwrap().before_ms, None);
    w.timeline.as_mut().unwrap().executions[1] = None;
    assert!(day_over_day(&w).is_none());
}

#[test]
fn the_digest_never_extrapolates_a_missing_half_hour_at_the_start_of_a_day() {
    let half_hours = |count| day_over_day(&workload(30, &vec![Some(1_000.0); count]));
    assert!(half_hours(47).is_none());
    for count in [48, 95] {
        let day = half_hours(count).unwrap();
        assert_eq!(day.last_ms, 48_000.0);
        assert!(day.before_ms.is_none());
    }
    assert_eq!(half_hours(96).unwrap().before_ms, Some(48_000.0));
}

#[test]
fn contradictory_intervals_cannot_supply_a_comparison_or_total() {
    let mut w = workload(12 * 60, &[Some(1_000.0); 4]);
    let t = w.timeline.as_mut().unwrap();
    t.starts.swap(1, 2);
    assert!(trend(&w).is_none());
    assert!(day_over_day(&w).is_none());
}
