use culprit_check_kit::{
    settings::parse_epoch_seconds,
    test_support::{ScanFixture, assert_reports, findings, severity},
};
use culprit_model::{
    Severity,
    finding::{Confidence, Finding},
    format::iso_from_epoch,
    workload::{QueryTrend, Timeline},
};

use crate::regression::RegressionDiagnosis;

/// A statement that ran 100 times in each of the ten buckets before the scan, for `averages` milliseconds a run,
/// beside `others` milliseconds of other work a bucket.
fn slowed(bucket_hours: f64, averages: [f64; 10], others: f64, started_at: Option<&str>) -> Vec<Finding> {
    let runs = 100.0;
    let time = averages.map(|average| average * runs);
    let end = parse_epoch_seconds(ScanFixture::TAKEN_AT).unwrap();
    let fixture = ScanFixture::healthy()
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
        .with(|fields| fields.server.started_at = started_at.map(Into::into))
        .admit();
    findings(&fixture, &RegressionDiagnosis)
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
        let found = slowed(bucket_hours, averages, 0.0, None);
        let key = "common.metric.extra_time_per_day";
        found[0].metrics.iter().any(|metric| metric.key == key)
    };
    assert!(!said_per_day(3.9));
    assert!(said_per_day(4.0));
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
