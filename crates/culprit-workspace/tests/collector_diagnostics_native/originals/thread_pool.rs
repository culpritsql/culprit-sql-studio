use super::*;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::digest,
    time::SourceContinuity,
};
use culprit_mysql_knowledge::{
    capture_dataset::MysqlCaptureDataset,
    galera::MARIADB_SERVER_UID_NAMESPACE,
    thread_pool::{MARIADB_THREAD_POOL_GROUPS, MariadbThreadGroup},
};
use culprit_protocol::{CollectionTarget, DiagnosticLifecycle, SourcePartition, diagnostic_revision::ReadLacks};

fn source(second: u32, count: u32, complete: bool) -> CollectionDescription {
    let identity = SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MYSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new(MARIADB_SERVER_UID_NAMESPACE),
        native: NativeIdentity::new("iFL88RG7XPipmQ5HOnA9iLqJw6w="),
    };
    CollectionDescription {
        target: CollectionTarget::Shared(identity.clone()),
        partition: SourcePartition::InstanceLocal { member: Some(identity), epoch: Some(digest(b"native start")) },
        source: MARIADB_THREAD_POOL_GROUPS.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Native(culprit_core::telemetry::NativeDataset::Mysql(
                MysqlCaptureDataset::ThreadPool,
            )),
            observed_from: format!("2020-01-01T12:00:{second:02}Z"),
            observed_until: format!("2020-01-01T12:00:{:02}Z", second + 1),
            records: count,
            sources: vec![StateSourceCoverage::observed(MARIADB_THREAD_POOL_GROUPS.into(), count, complete)],
        }),
    }
}
fn point(group: u32, queued: u64, stalled: bool) -> TelemetryRecord {
    let group = MariadbThreadGroup { group, active: 1, standby: 0, queued, stalled };
    let counters = group.counters().unwrap();
    TelemetryRecord::Operational(Observation::from_counters(MARIADB_THREAD_POOL_GROUPS, counters).unwrap())
}
/// The list has only groups that don't take their work.
#[test]
fn native_stall_and_pending_work_share_one_episode_until_that_group_drains() {
    let opened = observe(&source(0, 1, true), &[point(0, 5, true)], None, "stalled");
    let first = &opened.revisions[0].episode;
    assert_eq!(first.lifecycle, DiagnosticLifecycle::Active);
    let still = observe(&source(2, 1, true), &[point(0, 4, true)], Some(&opened.checkpoint), "persisted");
    assert_eq!(still.checkpoint.episodes.len(), 1);
    assert_eq!(still.checkpoint.episodes[0].id, first.id);
    for (queue, stalled) in [(0, true), (1, false)] {
        let gap = observe(&source(4, 1, true), &[point(0, queue, stalled)], Some(&still.checkpoint), "uncertain");
        assert!(gap.checkpoint.episodes[0].recovery.is_none());
    }
    let mut restarted = source(4, 1, true);
    if let SourcePartition::InstanceLocal { epoch, .. } = &mut restarted.partition {
        *epoch = Some(digest(b"other start"));
    }
    assert!(!first.original_observation_matches(&restarted, &point(0, 5, true)));
    let another = observe(&source(6, 1, true), &[point(1, 5, true)], Some(&still.checkpoint), "another");
    let ended = another.checkpoint.episodes.iter().find(|episode| episode.id == first.id).unwrap();
    assert_eq!(ended.lifecycle, DiagnosticLifecycle::Resolved, "only the other group stands still now");
    let cleared = observe(&source(6, 0, true), &[], Some(&still.checkpoint), "drained");
    assert_eq!(cleared.revisions[0].episode.id, first.id);
    assert_eq!(cleared.revisions[0].episode.lifecycle, DiagnosticLifecycle::Resolved);
}

/// So many groups are in trouble that this one can be among those that the answer had no room for.
#[test]
fn a_cut_list_without_the_group_says_that_the_end_cannot_be_seen_and_why() {
    let opened = observe(&source(0, 1, true), &[point(0, 5, true)], None, "stalled");
    let cut = observe(&source(2, 1, false), &[point(1, 5, true)], Some(&opened.checkpoint), "cut");
    let first = &opened.checkpoint.episodes[0];
    let kept = cut.checkpoint.episodes.iter().find(|episode| episode.id == first.id).unwrap();
    assert_eq!((kept.lifecycle, &kept.recovery), (DiagnosticLifecycle::Uncertain, &None));
    assert_eq!(kept.unseen_end.as_ref().map(|end| &end.why), Some(&ReadLacks::Part));
}
