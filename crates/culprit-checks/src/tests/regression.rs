use culprit_check_kit::{
    settings::parse_epoch_seconds,
    test_support::{ScanFixture, assert_reports, findings, severity},
};
use culprit_model::{
    Severity, WorkloadKind,
    finding::{Confidence, Finding},
    format::iso_from_epoch,
    t,
    workload::{PlanVariant, QueryTrend, Timeline, TimelineSource, Workload},
};

use super::queries::plan;
use crate::regression::{RegressionDiagnosis, regression_timeline_message_with};

/// A statement that ran 100 times in each of the ten buckets before the scan, for `averages` milliseconds a run,
/// beside `others` milliseconds of other work a bucket.
fn slowed(bucket_hours: f64, averages: [f64; 10], others: f64, started_at: Option<&str>) -> Vec<Finding> {
    let scan =
        slower(bucket_hours, averages, others).with(|fields| fields.server.started_at = started_at.map(Into::into));
    findings(&scan.admit(), &RegressionDiagnosis)
}

fn slower(bucket_hours: f64, averages: [f64; 10], others: f64) -> ScanFixture {
    let runs = 100.0;
    let time = averages.map(|average| average * runs);
    let end = parse_epoch_seconds(ScanFixture::TAKEN_AT).unwrap();
    ScanFixture::healthy()
        .query("orders", "SELECT total FROM app.orders WHERE id = 7", |query| {
            query.executions = runs * 10.0;
            query.total_time_ms = time.iter().sum();
            query.mean_time_ms = query.total_time_ms / query.executions;
            query.trend = Some(QueryTrend {
                time_ms: time.map(Some).to_vec(),
                executions: vec![Some(runs); 10],
                ..Default::default()
            });
        })
        .workload(|workload| {
            workload.timeline = Some(Timeline {
                source: Default::default(),
                starts: (0..10).map(|at| iso_from_epoch(end - (10 - at) as f64 * bucket_hours * 3_600.0)).collect(),
                end: ScanFixture::TAKEN_AT.into(),
                time_ms: time.map(|time| Some(time + others)).to_vec(),
                executions: vec![Some(runs + 1.0); 10],
                unknown: None,
            });
        })
}

/// Five days at one average, then five at another.
fn step(before: f64, after: f64, others: f64) -> Vec<Finding> {
    slowed(24.0, std::array::from_fn(|day| if day < 5 { before } else { after }), others, None)
}

/// The first value of each rule that reports, or reports worse, beside the last that doesn't.
#[test]
fn a_slowdown_is_graded_by_its_factor_share_and_time_a_day() {
    use Severity::{High, Low, Medium};

    assert_reports("regression:orders", High, step(1_000.0, 6_000.0, 0.0));
    assert_eq!(severity(step(1_000.0, 1_999.0, 0.0)), None);
    assert_eq!(severity(step(1_000.0, 2_000.0, 0.0)), Some(Medium));
    assert_eq!(severity(step(1_000.0, 5_999.0, 0.0)), Some(Medium));
    assert_eq!(severity(step(100.0, 599.0, 0.0)), Some(Low));
    assert_eq!(severity(step(100.0, 600.0, 0.0)), Some(Medium));
    // Twice as slow, but nobody waits for two milliseconds.
    assert_eq!(severity(step(1.0, 2.9, 0.0)), None);
    assert_eq!(severity(step(1.0, 3.0, 0.0)), Some(Low));
    // 600 seconds a day are 15 % of the database's time, then less, then too little to matter.
    assert_eq!(severity(step(1_000.0, 6_000.0, 3_400_000.0)), Some(High));
    assert_eq!(severity(step(1_000.0, 6_000.0, 3_401_000.0)), Some(Medium));
    assert_eq!(severity(step(1_000.0, 6_000.0, 19_400_000.0)), Some(Medium));
    assert_eq!(severity(step(1_000.0, 6_000.0, 19_401_000.0)), Some(Low));
}

#[test]
fn a_slowdown_has_to_last() {
    let days = |slow: [bool; 10]| slowed(24.0, slow.map(|slow| if slow { 6_000.0 } else { 1_000.0 }), 0.0, None);
    let (y, n) = (true, false);
    assert_eq!(days([n, n, n, n, n, y, y, y, y, n]).len(), 1);
    assert_eq!(days([n, n, n, n, n, y, y, y, n, n]).len(), 0);
    assert_eq!(days([n, n, n, n, n, n, n, n, n, y]).len(), 0);
}

/// Under twenty hours since the change, the extra time is said as counted, never as so much a day.
#[test]
fn a_slowdown_is_said_per_day_only_after_most_of_one() {
    let said_per_day = |bucket_hours: f64| {
        let averages: [f64; 10] = std::array::from_fn(|bucket| if bucket < 5 { 1_000.0 } else { 6_000.0 });
        let found = slowed(bucket_hours, averages, 0.0, None).remove(0);
        let metric = found.metrics.iter().find(|metric| metric.key.starts_with("common.metric.extra_time")).unwrap();
        let rate = t!("common.metric.extra_time_per_day");
        (metric.key == "common.metric.extra_time_per_day", metric.label == rate, found.summary.contains(" a day"))
    };
    assert_eq!(said_per_day(3.9), (false, false, false));
    assert_eq!(said_per_day(4.0), (true, true, true));
}

/// A restarted server reads from disk again, so its first slow hours prove nothing.
#[test]
fn a_slowdown_right_after_a_restart_is_only_watched() {
    let hours = |started_at| {
        let found = slowed(1.0, std::array::from_fn(|hour| if hour < 5 { 1_000.0 } else { 6_000.0 }), 0.0, started_at);
        let [finding] = found.as_slice() else { panic!("{} findings", found.len()) };
        (finding.severity, finding.confidence)
    };
    assert_eq!(hours(None), (Severity::High, Confidence::High));
    assert_eq!(hours(Some("2026-10-11T05:00:00Z")), (Severity::Low, Confidence::Low));
    assert_eq!(hours(Some("2026-10-11T07:00:00Z")), (Severity::Low, Confidence::Low));
    assert_eq!(hours(Some("2026-10-11T04:59:00Z")), (Severity::High, Confidence::High));
}

/// Five days at a second a run, then five at six, as `change` leaves the workload.
fn slower_with(change: impl FnOnce(&mut Workload)) -> Vec<Finding> {
    let scan = slower(24.0, std::array::from_fn(|day| if day < 5 { 1_000.0 } else { 6_000.0 }), 0.0);
    findings(&scan.workload(change).admit(), &RegressionDiagnosis)
}

fn first_seen(id: &str, runs: f64, mean_ms: f64, first: Option<&str>) -> PlanVariant {
    PlanVariant { first_seen: first.map(Into::into), ..plan(id, runs, mean_ms) }
}

/// The plans it changed from and to, if any.
fn plan_change(plans: Vec<PlanVariant>) -> Option<(String, String)> {
    let [finding] = <[_; 1]>::try_from(slower_with(|workload| workload.queries[0].plans = plans)).unwrap();
    let change = finding.facts.plan_change?;
    assert!(finding.title.contains("when its plan changed"), "{}", finding.title);
    Some((change.from, change.to))
}

/// The slow days start on Oct 6 at noon, the day before on Oct 5.
#[test]
fn a_plan_change_is_a_slower_plan_that_started_with_the_slow_period() {
    const BEFORE: Option<&str> = Some("2026-10-02T12:00:00Z");
    let changed = |first: &str, mean_ms: f64, runs: f64| {
        plan_change(vec![first_seen("old", 500.0, 1_000.0, BEFORE), first_seen("new", runs, mean_ms, Some(first))])
    };
    let change = Some(("old".to_owned(), "new".to_owned()));
    assert_eq!(changed("2026-10-06T12:00:00Z", 6_000.0, 500.0), change);
    // As early as the bucket before the step, and as late as the end of its first one.
    assert_eq!(changed("2026-10-05T12:00:00Z", 6_000.0, 500.0), change);
    assert_eq!(changed("2026-10-05T11:59:00Z", 6_000.0, 500.0), None);
    assert_eq!(changed("2026-10-07T12:00:00Z", 6_000.0, 500.0), change);
    assert_eq!(changed("2026-10-07T12:01:00Z", 6_000.0, 500.0), None);
    // It has to be slower by half, and to have run.
    assert_eq!(changed("2026-10-06T12:00:00Z", 1_500.0, 500.0), change);
    assert_eq!(changed("2026-10-06T12:00:00Z", 1_499.0, 500.0), None);
    assert_eq!(changed("2026-10-06T12:00:00Z", 6_000.0, 1.0), change);
    assert_eq!(changed("2026-10-06T12:00:00Z", 6_000.0, 0.0), None);
}

#[test]
fn the_plan_before_ran_at_least_five_times_and_earlier() {
    const NEW: Option<&str> = Some("2026-10-06T13:00:00Z");
    let before = |runs: f64, first: Option<&str>| {
        plan_change(vec![first_seen("old", runs, 1_000.0, first), first_seen("new", 500.0, 6_000.0, NEW)]).is_some()
    };
    assert!(before(5.0, Some("2026-10-02T12:00:00Z")));
    assert!(!before(4.0, Some("2026-10-02T12:00:00Z")));
    assert!(before(5.0, None), "a plan from before the history began");
    assert!(before(5.0, Some("2026-10-06T11:59:00Z")));
    assert!(!before(5.0, Some("2026-10-06T12:00:00Z")));
    // The busiest of the new plans is compared with the fastest of the old ones.
    let several = plan_change(vec![
        first_seen("slow", 500.0, 2_000.0, None),
        first_seen("fast", 500.0, 1_000.0, None),
        first_seen("rare", 10.0, 9_000.0, NEW),
        first_seen("busy", 490.0, 6_000.0, NEW),
    ]);
    assert_eq!(several, Some(("fast".into(), "busy".into())));
}

#[test]
fn without_a_new_plan_the_summary_says_what_is_known_of_the_plans() {
    let summary =
        |plans: Vec<PlanVariant>| slower_with(|workload| workload.queries[0].plans = plans)[0].summary.clone();
    let two = summary(vec![first_seen("a", 500.0, 1_000.0, None), first_seen("b", 500.0, 6_000.0, None)]);
    assert!(two.contains("No new plan started when it got slower"), "{two}");
    for plans in [vec![], vec![first_seen("a", 1_000.0, 3_500.0, None)]] {
        let unknown = summary(plans);
        assert!(unknown.contains("does not establish which plan"), "{unknown}");
    }
}

#[test]
fn a_timeline_says_how_exact_its_start_is() {
    let from = |source: TimelineSource| {
        let found = slower_with(|workload| workload.timeline.as_mut().unwrap().source = source);
        found.first().map(|finding| {
            let scans = finding.caveats.iter().any(|caveat| caveat.contains("built this trend from its own scans"));
            (finding.confidence, scans)
        })
    };
    assert_eq!(from(TimelineSource::IntervalHistory), Some((Confidence::High, false)));
    assert_eq!(from(TimelineSource::Scans), Some((Confidence::Medium, true)));
    assert_eq!(from(TimelineSource::NativeIntervals), Some((Confidence::Medium, false)));
    // A log of the slow runs says nothing about the typical one.
    assert_eq!(from(TimelineSource::SlowLog), None);
    assert_eq!(from(TimelineSource::TerminalQueryLog), None);
}

/// A finding from another source takes the step in, so its sentence names where the timeline came from.
#[test]
fn a_step_told_by_another_finding_names_the_source_of_its_timeline() {
    let told = |source: TimelineSource| {
        let averages = std::array::from_fn(|day| if day < 5 { 1_000.0 } else { 6_000.0 });
        let scan = slower(24.0, averages, 0.0).workload(|workload| workload.timeline.as_mut().unwrap().source = source);
        let admitted = scan.admit();
        let workload = admitted.base().fields().workload.as_ref().unwrap();
        regression_timeline_message_with(workload, None, "orders", workload.queries.iter(), "time".to_owned().into())
            .unwrap()
            .render()
    };
    let history = told(TimelineSource::IntervalHistory);
    assert!(history.starts_with("Timeline from fixture-workload: until "), "{history}");
    // A source that only keeps totals has no timeline: Culprit's scans made it.
    let compared = told(TimelineSource::Scans);
    assert!(compared.starts_with("Timeline from Culprit's own scans: until "), "{compared}");
}

#[test]
fn the_extra_time_is_named_after_where_it_was_counted() {
    let summary = |kind: Option<WorkloadKind>| slower_with(|workload| workload.kind = kind)[0].summary.clone();
    assert!(!summary(None).contains("log"), "{}", summary(None));
    assert_ne!(summary(Some(WorkloadKind::SlowLog)), summary(None));
    assert_eq!(summary(Some(WorkloadKind::PlanCache)), summary(None));
}

#[test]
fn a_step_that_hardly_costs_the_database_is_left_out() {
    let told = |others: f64| !step(1_000.0, 6_000.0, others).is_empty();
    // 500 extra seconds a day are a hundredth of 50,000.
    assert!(told(49_400_000.0));
    assert!(!told(49_500_000.0));
}

#[test]
fn a_timeline_of_fewer_than_four_buckets_shows_no_step() {
    let cut = |buckets: usize| {
        slower_with(|workload| {
            let timeline = workload.timeline.as_mut().unwrap();
            timeline.starts.drain(..10 - buckets);
            timeline.time_ms =
                [100_000.0, 100_000.0, 600_000.0, 600_000.0][..buckets].iter().copied().map(Some).collect();
            timeline.executions = vec![Some(100.0); buckets];
            let trend = workload.queries[0].trend.as_mut().unwrap();
            trend.time_ms = timeline.time_ms.clone();
            trend.executions = timeline.executions.clone();
        })
        .len()
    };
    assert_eq!(cut(4), 1);
    assert_eq!(cut(3), 0);
}
