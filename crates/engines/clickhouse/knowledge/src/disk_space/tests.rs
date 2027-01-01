use super::*;
use crate::evidence::ClickHouseQueryResources;
use culprit_check_kit::{
    Finding,
    outlook::{EarlierLevel, EarlierLevels},
    test_support::{FixtureScan, ScanFixture, assert_reports, findings},
};
use culprit_model::{ledger::UtcHour, outlook::Outlook};

const SIZE: u64 = 1_000 << 30;

fn disk(used_percent: u64) -> ClickHouseObservation {
    ClickHouseObservation::DiskSpace(ClickHouseDiskSpace {
        node: "n1".into(),
        database: "app".into(),
        observed_us: 1,
        disk: "default".into(),
        available_bytes: SIZE / 100 * (100 - used_percent),
        total_bytes: SIZE / 100 * 100,
    })
}

/// What was read on each of the fourteen days before, if so many percent came in each day.
fn two_weeks(fixture: &FixtureScan, used_percent: f64, per_day: f64) -> EarlierLevels {
    let now = UtcHour::containing(&fixture.base().fields().taken_at);
    let ClickHouseObservation::DiskSpace(row) = disk(0) else { unreachable!() };
    let limit = limit_of(&row);
    let level = |day: i64| {
        let used = limit.room * (used_percent - per_day * day as f64) / 100.0;
        EarlierLevel { at: now.earlier(day * 24), last: used, highest: used }
    };
    EarlierLevels::new(now, [(limit.limit.clone(), (1..=14).map(level).collect())].into())
}

fn judged(used_percent: u64, per_day: Option<f64>) -> Vec<Finding> {
    let mut fixture = ScanFixture::shipped(&culprit_clickhouse_portable::PROFILE).admit();
    if let Some(per_day) = per_day {
        let earlier = two_weeks(&fixture, used_percent as f64, per_day);
        fixture = fixture.with_earlier_levels(earlier);
    }
    let point = disk(used_percent);
    let found = findings(&fixture, &bind(fixture.origin(), [&point].into_iter(), std::iter::empty()));
    let ClickHouseObservation::DiskSpace(row) = &point else { unreachable!() };
    assert!(found.iter().all(|finding| finding.id.subject_key() == row.subject_key()));
    found
}

#[test]
fn a_disk_is_reported_from_four_fifths_and_needs_somebody_from_95_percent() {
    assert!(judged(79, None).is_empty());
    assert_reports("disk-space:n1:default", Severity::Low, judged(80, None));

    let [tight] = judged(94, None).try_into().unwrap();
    assert_eq!((tight.severity, tight.actionability), (Severity::Low, Actionability::Information));
    let [reached] = judged(95, None).try_into().unwrap();
    assert_eq!((reached.severity, reached.actionability), (Severity::Medium, Actionability::NeedsAttention));
    assert_eq!(reached.title, "The disk default is 95% full");
}

#[test]
fn a_disk_that_fills_up_is_reported_weeks_before() {
    let [soon] = judged(60, Some(2.0)).try_into().unwrap();
    assert!(matches!(soon.facts.outlook, Some(Outlook::ReachesLimit { .. })), "{:?}", soon.facts.outlook);
    assert_eq!((soon.severity, soon.actionability), (Severity::Low, Actionability::NeedsAttention));
    assert_eq!(soon.title, "The disk default is full in about 20 days");

    assert!(judged(60, Some(0.0)).is_empty());
    assert!(judged(60, Some(0.1)).is_empty(), "that takes more than a year");
}

#[test]
fn the_statements_that_wrote_the_most_are_named() {
    let fixture = ScanFixture::shipped(&culprit_clickhouse_portable::PROFILE).admit();
    let wrote = |bytes_written| ClickHouseQueryResources { bytes_written, ..Default::default() };
    let logged = [("small", Some(1)), ("reads", Some(0)), ("large", Some(9 << 30)), ("old-report", None)]
        .into_iter()
        .chain([("medium", Some(1 << 30)), ("second", Some(1 << 30))])
        .map(|(id, bytes)| (id, wrote(bytes)))
        .collect::<Vec<_>>();
    let statements = logged.iter().map(|(id, resources)| LoggedStatement { id, executions: 1.0, resources });
    let point = disk(96);
    let [full] = findings(&fixture, &bind(fixture.origin(), [&point].into_iter(), statements)).try_into().unwrap();
    assert_eq!(full.queries.iter().map(|query| &*query.id).collect::<Vec<_>>(), ["large", "medium", "second"]);
    assert!(full.summary.contains("The listed statements wrote the most in this database"), "{}", full.summary);

    let [nobody] = judged(96, None).try_into().unwrap();
    assert!(nobody.queries.is_empty() && !nobody.summary.contains("listed"), "{}", nobody.summary);
}
