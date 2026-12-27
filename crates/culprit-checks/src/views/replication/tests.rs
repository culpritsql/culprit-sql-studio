use super::*;
use culprit_check_kit::test_support::profile;
use culprit_model::{DatabaseIdentity, ErrorCode};
use culprit_protocol::{NativeReadContext, SourcePartition, replication_membership::admit};
use std::{
    cell::Cell,
    time::{Duration, SystemTime},
};

#[test]
fn only_selected_details_are_rendered_and_must_match_their_classified_state() {
    let classified = Cell::new(0);
    let rendered = Cell::new(0);
    let rows = [false, true, true];
    let ordered = || rows.iter().enumerate().map(|(i, row)| (("source", i.to_string()), row));
    let conditions = |alert: &bool| {
        classified.set(classified.get() + 1);
        alert.then_some(ReplicationCondition::Disconnected).into_iter().collect()
    };
    let (state_rows, entries) = select(ordered(), 1, conditions, |alert| {
        assert!(*alert);
        rendered.set(rendered.get() + 1);
        let mut details = unknown(MeasurementScope::Server);
        details.conditions.push(ReplicationCondition::Disconnected);
        (details, None)
    })
    .unwrap();
    assert_eq!((classified.get(), rendered.get(), state_rows), (3, 1, 2));
    assert_eq!(entries[0].reference.observation_key, "1");
    assert!(select(ordered(), 1, conditions, |_| (unknown(MeasurementScope::Server), None)).is_err());
}

fn read(
    source: StateSourceCoverage,
    rows: &[bool],
    complete: bool,
    context: ObservationReadContext,
) -> ReplicationReport {
    let sources = [source];
    let rows: Vec<_> = rows.iter().copied().enumerate().collect();
    let key = |row: &(usize, bool)| Some(("replicas", format!("{:04}", row.0)));
    let membership = admit(&sources, &rows, complete, |_| true, key).unwrap();
    let conditions = |row: &(usize, bool)| row.1.then_some(ReplicationCondition::Disconnected).into_iter().collect();
    explain(membership, context, 2, Vec::new(), conditions, |row| {
        let mut details = unknown(MeasurementScope::Server);
        details.conditions = conditions(row);
        (details, None)
    })
    .unwrap()
}

fn collector_clock() -> ObservationReadContext {
    ObservationReadContext::collector(SystemTime::UNIX_EPOCH, SystemTime::UNIX_EPOCH + Duration::from_nanos(1)).unwrap()
}

/// A report limits what it says by what the read could establish.
#[test]
fn a_report_names_every_limit_of_its_read() {
    let limits = |report: &ReplicationReport| {
        [
            t!("view.replication.limit.read"),
            t!("view.replication.limit.source"),
            t!("view.replication.limit.presentation"),
            t!("view.replication.limit.collector_clock"),
            t!("view.replication.limit.origin"),
        ]
        .map(|limit| report.limitations.contains(&limit))
    };
    let collected = |count| StateSourceCoverage::collected("replicas".into(), count);
    let whole = read(collected(2), &[false, true], true, collector_clock());
    assert_eq!(limits(&whole), [false, false, false, true, false]);
    assert_eq!((whole.sources[0].state, whole.sources[0].reason.is_none()), (SourceState::Collected, true));
    let order: Vec<_> = whole.entries.iter().map(|entry| entry.reference.observation_key.as_str()).collect();
    assert_eq!((whole.state_rows, order), (1, vec!["0001", "0000"]), "the replica with a condition comes first");

    let long = read(collected(3), &[false; 3], true, collector_clock());
    assert_eq!(limits(&long), [false, false, true, true, false]);
    assert_eq!((long.observed_rows, long.presented_rows, long.state_rows), (3, 2, 0));
    let narrow = read(StateSourceCoverage::observed("replicas".into(), 1, false), &[false], true, collector_clock());
    assert_eq!(limits(&narrow), [false, true, false, true, false]);
    let cut = read(collected(2), &[false], false, collector_clock());
    assert_eq!(limits(&cut), [true, false, false, true, false]);
    let native = |partition| {
        let context = NativeReadContext {
            target: DatabaseIdentity::server(profile::ID, "orders", "db.invalid", 1000, None).into(),
            partition,
            observed_from: "2026-10-11T12:00:00Z".into(),
            observed_until: "2026-10-11T12:00:01Z".into(),
            database_writable: None,
        };
        limits(&read(collected(0), &[], true, ObservationReadContext::Native { context: Box::new(context) }))
    };
    let member = SourcePartition::InstanceLocal { member: None, epoch: None };
    assert_eq!(native(member), [false, false, false, false, true], "nobody knows which server answered");
}

/// A source is partial when it lost rows, and says why it gave none or not all of them.
#[test]
fn a_source_says_what_became_of_its_rows() {
    let told = |source: StateSourceCoverage, rows, complete| {
        let told = outcome(&source, rows, complete).unwrap();
        (told.state, told.reason.map(|reason| reason.to_string()))
    };
    let collected = || StateSourceCoverage::collected("replicas".into(), 2);
    let lost = Some(t!("view.replication.limit.read"));
    assert_eq!(told(collected(), 2, true), (SourceState::Collected, None));
    assert_eq!(told(collected(), 1, true), (SourceState::Partial, lost.clone()));
    assert_eq!(told(collected(), 2, false), (SourceState::Partial, lost));
    let first = collected().with_part(Some(culprit_model::coverage::SourcePart::FirstRows { of: None }));
    let more = "Only the first 2 rows of replicas were read. There are more.";
    assert_eq!(told(first, 2, true), (SourceState::Partial, Some(more.into())));
    let denied = StateSourceCoverage::unavailable("replicas".into(), ErrorCode::PermissionDenied, None);
    let refused = Some(t!("view.replication.source_error"));
    assert_eq!(told(denied, 0, false), (SourceState::Unavailable, refused));
}
