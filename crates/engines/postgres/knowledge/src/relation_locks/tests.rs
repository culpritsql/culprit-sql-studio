use super::{
    ActivityKey, ActivityWaitOwner, NativeRelationLockEdge, PostgresLockBlocker, PostgresLockPoint,
    PostgresRelationLockMode, PostgresRelationLockTag,
};
use culprit_model::NativeActivityIdentity;
use culprit_protocol::TransactionWaitOwner;
fn key(pid: &str) -> ActivityKey {
    ActivityKey {
        session: NativeActivityIdentity { id: pid.into(), generation: "2020-01-01T11:00:00.000000Z".into() },
        request: Some(NativeActivityIdentity { id: "statement".into(), generation: "2020-01-01T11:59:00Z".into() }),
        transaction: None,
    }
}
fn point() -> PostgresLockPoint {
    PostgresLockPoint {
        observed_at: "2020-01-01T12:00:00Z".into(),
        waiter: key("42"),
        waiter_matches: true,
        single_backend: true,
        actor_rows: 3,
        resource: Some(PostgresRelationLockTag { database_oid: "42".into(), relation_oid: "12345".into() }),
        requested_mode: Some(PostgresRelationLockMode::AccessShare),
        snapshot_rows: 6,
        blockers_complete: true,
        blockers: vec![PostgresLockBlocker {
            native_pid: "43".into(),
            actor: Some(key("43")),
            single_backend: true,
            granted_modes: vec![PostgresRelationLockMode::AccessShare],
            waiting_mode: Some(PostgresRelationLockMode::AccessExclusive),

            output_context: None,
        }],
    }
}
#[test]
fn all_native_relation_modes_follow_the_documented_symmetric_conflict_matrix_and_unknown_never_guesses() {
    use PostgresRelationLockMode::*;
    let modes = [
        AccessShare,
        RowShare,
        RowExclusive,
        ShareUpdateExclusive,
        Share,
        ShareRowExclusive,
        Exclusive,
        AccessExclusive,
    ];
    let expected = [128u8, 192, 240, 248, 236, 252, 254, 255];
    for (a, mode) in modes.iter().enumerate() {
        assert_eq!(PostgresRelationLockMode::from_native(mode.native()), *mode);
        for (b, other) in modes.iter().enumerate() {
            assert_eq!(mode.conflicts_with(other), Some(expected[a] & (1 << b) != 0));
            assert_eq!(mode.conflicts_with(other), other.conflicts_with(mode));
        }
        assert_eq!(mode.conflicts_with(&Unknown("future-native-mode".into())), None);
    }
    assert_eq!(AccessShare.conflicts_with(&AccessShare), Some(false));
    assert_eq!(AccessExclusive.conflicts_with(&AccessShare), Some(true));
}
#[test]
fn pending_only_granted_only_and_mixed_edges_remain_distinct_and_parallel_or_cut_is_unknown() {
    let original = point();
    assert!(original.is_valid_for(&key("42")));
    assert_eq!(original.edge(&original.blockers[0]), NativeRelationLockEdge::PendingOnlyConflict);
    let mut granted = original.clone();
    granted.requested_mode = Some(PostgresRelationLockMode::AccessExclusive);
    granted.blockers[0].waiting_mode = None;
    assert_eq!(granted.edge(&granted.blockers[0]), NativeRelationLockEdge::GrantedConflict);
    let mut mixed = original.clone();
    mixed.blockers[0].granted_modes.push(PostgresRelationLockMode::AccessExclusive);
    assert_eq!(mixed.edge(&mixed.blockers[0]), NativeRelationLockEdge::GrantedAndPendingConflict);
    for change in 0..5 {
        let mut changed = original.clone();
        match change {
            0 => changed.single_backend = false,
            1 => changed.blockers[0].single_backend = false,
            2 => changed.blockers_complete = false,
            3 => changed.blockers[0].actor = None,
            _ => changed.blockers[0].granted_modes.push(PostgresRelationLockMode::Unknown("future-mode".into())),
        }
        if change == 3 {
            changed.blockers[0].single_backend = false;
        }
        assert!(changed.is_valid_for(&key("42")), "{change}");
        assert_eq!(changed.edge(&changed.blockers[0]), NativeRelationLockEdge::Unknown, "{change}");
    }
}
#[test]
fn native_provenance_rejects_reused_actor_invalid_oids_contradictory_counts_and_control_text() {
    let original = point();
    for change in 0..9 {
        let mut changed = original.clone();
        match change {
            0 => changed.waiter.session.generation = "other-generation".into(),
            1 => changed.resource.as_mut().unwrap().relation_oid = "0".into(),
            2 => changed.resource.as_mut().unwrap().database_oid = "042".into(),
            3 => changed.snapshot_rows = 0,
            4 => changed.blockers.push(changed.blockers[0].clone()),
            5 => changed.requested_mode = Some(PostgresRelationLockMode::Unknown("bad\nmode".into())),
            6 => changed.waiter_matches = false,
            7 => changed.actor_rows = 0,
            _ => changed.blockers[0].actor = Some(key("44")),
        }
        assert!(!changed.is_valid_for(&key("42")), "{change}");
    }
    let mut prepared = original.clone();
    prepared.blockers[0].native_pid = "0".into();
    prepared.blockers[0].actor = None;
    prepared.blockers[0].single_backend = false;
    assert!(prepared.is_valid_for(&key("42")));
    assert_eq!(prepared.edge(&prepared.blockers[0]), NativeRelationLockEdge::Unknown);
    assert!(matches!(
        prepared.blockers[0].owner(),
        ActivityWaitOwner::Transaction { owner: TransactionWaitOwner::Prepared, .. }
    ));
}

#[test]
fn a_lock_belongs_only_to_the_read_that_was_asked_who_blocks_whom() {
    use culprit_model::{DatabaseIdentity, EngineId, ObservationBounds};
    use culprit_protocol::{
        CollectionTarget,
        blocking::own_lock::{LockQuestion, LockRead, OwnLock},
    };
    let point = point();
    let target = |engine| CollectionTarget::from(DatabaseIdentity::server(engine, "shop", "server.test", 5432, None));
    let [own, foreign] = [target(crate::ID), target(EngineId::from_static("test-extension"))];
    let fits = |target: &CollectionTarget, from: &str, question| {
        let bounds = ObservationBounds::new(from, "2020-01-01T12:00:02Z").unwrap();
        point.fits_read(&LockRead { target, bounds, asked: &point.waiter, statement: None, question })
    };
    assert_eq!(point.waiter(), &key("42"));
    assert!(fits(&own, &point.observed_at, LockQuestion::WhoBlocksWhom));
    assert!(!fits(&own, &point.observed_at, LockQuestion::OwnOfEngine));
    assert!(!fits(&foreign, &point.observed_at, LockQuestion::WhoBlocksWhom));
    assert!(!fits(&own, "2020-01-01T12:00:01Z", LockQuestion::WhoBlocksWhom));
}

#[test]
fn a_locked_relation_without_a_name_is_told_by_its_native_ids() {
    use culprit_check_kit::lock_advice::{OwnLockResource, QueueSubject};
    let QueueSubject::Proven(name) = point().resource.unwrap().subject() else { panic!("the server names it") };
    assert_eq!(name.render(), "native relation 12345 in database OID 42");
}

#[test]
fn the_native_point_must_describe_the_waiter_and_its_requested_relation_lock() {
    use culprit_protocol::activity::{ActivityLock, LockWait};
    let native = point();
    let mut lock = LockWait::<PostgresLockPoint> {
        session: "42".into(),
        mode: Some("AccessShareLock".into()),
        resource: Some("relation".into()),
        object: None,
        index: None,
        native: None,
    };
    assert!(native.is_valid_for_lock(&key("42"), &lock));
    assert!(!native.is_valid_for_lock(&key("44"), &lock));
    lock.resource = Some("transactionid".into());
    assert!(!native.is_valid_for_lock(&key("42"), &lock));
    lock.resource = Some("relation".into());
    lock.mode = Some("RowShareLock".into());
    assert!(!native.is_valid_for_lock(&key("42"), &lock));
}

#[test]
fn the_queue_requires_one_matching_backend_and_only_reports_conflicting_grants() {
    use culprit_protocol::blocking::queue::QueueLock;
    let mut native = point();
    native.blockers[0].granted_modes.push(PostgresRelationLockMode::AccessExclusive);
    let queue = native.queue_point().unwrap();
    assert!(queue.participant_matches);
    assert_eq!(queue.blockers[0].conflicting_granted_modes, ["AccessExclusiveLock"]);
    native.single_backend = false;
    assert!(!native.queue_point().unwrap().participant_matches);
}

#[test]
fn a_native_session_dependency_requires_the_same_owner_and_no_pending_lock() {
    use culprit_model::blocking::OutputBlockingIssue;
    use culprit_protocol::{
        activity::NativeBlockingOwnerContext,
        blocking::output::{OutputBlockingDependency, OutputLock},
    };
    let mut native = point();
    let blocker = &mut native.blockers[0];
    let owner = blocker.owner();
    blocker.output_context = Some(NativeBlockingOwnerContext {
        owner: owner.clone(),
        actor: blocker.actor.clone(),
        statement: None,
        native_wait: None,
        wait_ms: None,
        current_requests: None,
        complete_request_population: false,
    });
    blocker.waiting_mode = None;
    assert!(native.is_valid_for(&key("42")));
    let unrelated = ActivityWaitOwner::Session { id: "44".into(), generation: None };
    assert!(native.output_for(&unrelated).unwrap().is_none());
    let dependency = native.output_for(&owner).unwrap().unwrap();
    assert_eq!(dependency.kind, OutputBlockingDependency::NativeSession);
    native.blockers[0].waiting_mode = Some(PostgresRelationLockMode::RowShare);
    assert!(matches!(native.output_for(&owner), Err(OutputBlockingIssue::PointChanged)));
}
