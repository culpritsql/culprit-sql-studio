use super::*;
use culprit_check_kit::declared_incident::{IncidentCase, KnownCase};
use culprit_model::Counter;
use culprit_mysql_knowledge::own_histories::MysqlChange;
use culprit_mysql_knowledge::{
    group_replication::MysqlGroupReplicationPoint, member_history::ReplicationMemberCondition,
};
use culprit_protocol::declared_reads::ReadRow;

fn galera(index: u32, certified: u64, aborted: u64, node: &str) -> Frame {
    let mut frame = pressure_providers::galera(index, 0);
    let [TelemetryRecord::Operational(row)] = frame.records.as_mut_slice() else { unreachable!() };
    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
        culprit_mysql_knowledge::facts::MysqlFact::MariadbGalera(point),
    )) = &mut row.body
    else {
        unreachable!()
    };
    point.node_uuid = Some(node.into());
    point.certification_failures = Some(Counter::new(certified));
    point.applier_aborts = Some(Counter::new(aborted));
    frame
}

fn group(index: u32, conflicts: u64, rolled_back: u64, view: &str, local: bool) -> Frame {
    let mut frame = pressure_providers::group(index, 0);
    for record in &mut frame.records {
        let TelemetryRecord::Operational(row) = record else { unreachable!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
            culprit_mysql_knowledge::facts::MysqlFact::MysqlGroupReplication(point),
        )) = &mut row.body
        else {
            unreachable!()
        };
        if let MysqlGroupReplicationPoint::Statistics(stats) = point.as_mut() {
            if !local {
                stats.member_id = "aaaaaaaa-1111-4000-8000-000000000001".into();
            }
            stats.conflicts = Some(Counter::new(conflicts));
            stats.local_rollback = Some(Counter::new(rolled_back));
            stats.view_id = Some(view.into());
            row.key = point.key().unwrap();
        }
    }
    frame
}

/// What an incident says after the read: how many times it happened, and how many details its first time has.
async fn verify_intervals(frames: impl IntoIterator<Item = (Frame, Option<(u32, usize)>)>) {
    let mut history = sealed_history::SealedHistory::new().await;
    let mut earlier: Option<CaptureIdentity> = None;
    let mut opened = None;
    for (frame, expected) in frames {
        let capture = history.capture(frame).await;
        let revisions = history.analyze_and_replay(&capture).await;
        if let Some((times, details)) = expected {
            let [revision] = revisions.as_slice() else { panic!("expected one published member incident") };
            let Some(CounterIncidentInterval::Mysql(MysqlChange::Member(interval))) =
                revision.episode.signal.counter_interval()
            else {
                panic!("expected a write conflict interval")
            };
            assert_eq!(sealed_history::times(revision, [earlier.as_ref().unwrap(), &capture]), times);
            assert_eq!(opened.get_or_insert_with(|| revision.episode.id.clone()), &revision.episode.id);
            assert!(revision.inputs.contains(&interval.before.reference));
            assert_eq!(interval.recorded_details().len(), details);
            assert!(!interval.title().render().is_empty());
        } else {
            assert!(revisions.is_empty(), "unexpected write conflict at {capture:?}");
        }
        earlier = Some(capture);
    }
}

#[tokio::test]
async fn galera_reports_overlapping_counters_once_and_authenticates_the_member() {
    let node = "aaaaaaaa-1111-4000-8000-000000000001";
    let other = "aaaaaaaa-1111-4000-8000-000000000002";
    let base = 9_007_199_254_740_993;
    verify_intervals([
        (galera(0, base, 0, node), None),
        (galera(1, base + 40, 40, node), Some((1, 1))),
        (galera(2, base + 40, 40, node), None),
        (galera(3, base + 40, 50, node), Some((2, 1))),
        (galera(4, 10, 60, node), None),
        (galera(5, 20, 70, other), None),
    ])
    .await;
}

#[tokio::test]
async fn group_attributes_only_local_rollbacks_to_the_original_member_in_the_same_view() {
    verify_intervals([
        (group(0, 0, 0, "1:1", true), None),
        (group(1, 30, 0, "1:1", true), None),
        (group(2, 40, 10, "1:1", true), Some((1, 0))),
        (group(3, 49, 19, "1:1", true), None),
        (group(4, 60, 30, "1:2", true), None),
        (group(5, 70, 40, "1:2", false), None),
        (group(6, 80, 50, "1:2", false), None),
        (group(7, 90, 60, "1:2", true), None),
    ])
    .await;
}

#[tokio::test]
async fn galera_keeps_material_flow_control_separate_from_conflict_and_queue_counts() {
    const SECOND: u64 = 1_000_000_000;
    let mut history = sealed_history::SealedHistory::new().await;
    let mut previous_capture: Option<CaptureIdentity> = None;
    let mut times = std::collections::BTreeMap::new();
    // Native SHOW takes up to one second here. Measure against the widest possible elapsed interval.
    let frames: &[(u32, u64, u64, &[ReplicationMemberCondition])] = &[
        (0, 0, 0, &[]),
        (1, SECOND - 1, 0, &[]),
        (2, 2 * SECOND, 10, &[ReplicationMemberCondition::FlowControl, ReplicationMemberCondition::WriteConflicts]),
        (5, 3 * SECOND, 10, &[]), // one second out of seven falls below 20%
        (6, 7 * SECOND, 10, &[]), // four paused seconds cannot fit in a three-second window
        (7, 0, 10, &[]),
        (8, SECOND, 10, &[ReplicationMemberCondition::FlowControl]),
        (9, SECOND, 10, &[]),
    ];
    for &(index, paused, conflicts, expected) in frames {
        let mut frame = galera(index, conflicts, 0, "aaaaaaaa-1111-4000-8000-000000000001");
        let [TelemetryRecord::Operational(row)] = frame.records.as_mut_slice() else { unreachable!() };
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mysql(
            culprit_mysql_knowledge::facts::MysqlFact::MariadbGalera(point),
        )) = &mut row.body
        else {
            unreachable!()
        };
        point.paused_nanoseconds = Some(Counter::new(paused));
        let parent = history.capture(frame).await;
        let revisions = history.analyze_and_replay(&parent).await;
        let actual: Vec<_> = revisions
            .iter()
            .map(|change| {
                let Some(CounterIncidentInterval::Mysql(MysqlChange::Member(interval))) =
                    change.episode.signal.counter_interval()
                else {
                    panic!("expected member interval")
                };
                let count = times.entry(change.episode.id.clone()).and_modify(|times| *times += 1).or_insert(1);
                assert_eq!(sealed_history::times(change, [previous_capture.as_ref().unwrap(), &parent]), *count);
                assert!(!interval.title().render().is_empty());
                interval.condition
            })
            .collect();
        assert_eq!(actual.len(), expected.len(), "at capture {index}");
        assert!(expected.iter().all(|condition| actual.contains(condition)));
        previous_capture = Some(parent);
    }
    assert_eq!(times.into_values().collect::<std::collections::BTreeSet<_>>(), [1, 2].into());
}
