use crate::{
    SnapshotDraft, SnapshotDraft as Snapshot,
    analysis::history::{has_digest_start, start_digest_at},
};
use culprit_model::{
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    time::ResetMarker,
};
use culprit_mssql::catalog::index_operations::contention::IndexContention;

fn owner(member: &str) -> SharedResourceIdentity {
    SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Node,
        namespace: NativeIdentity::new("native-cluster-private"),
        native: NativeIdentity::new(member),
    }
}

fn scan(taken_at: &str, count: f64) -> SnapshotDraft {
    let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
    let mut index = snapshot.indexes[0].clone();
    index.schema = "shop".into();
    index.table = "orders".into();
    index.name = "ix_orders".into();
    index.native = Some(
        IndexContention {
            source_owner: Some(owner("native-member-a-private")),
            reset: ResetMarker::Generation("native-index-generation-1".into()),
            row_lock_waits: count,
            row_lock_wait_ms: count * 2.0,
            lock_escalations: count,
            ..Default::default()
        }
        .into(),
    );
    snapshot.indexes = vec![index];
    snapshot.taken_at = taken_at.into();
    snapshot
}

fn before() -> SnapshotDraft {
    scan("2026-11-14T10:00:00Z", 0.0)
}

fn after() -> SnapshotDraft {
    scan("2026-11-14T11:00:00Z", 100.0)
}

fn counters(snapshot: &mut SnapshotDraft) -> &mut IndexContention {
    snapshot.indexes[0].contention_mut().unwrap()
}

fn assert_uncomparable(previous: &SnapshotDraft, current: &SnapshotDraft) {
    assert!(current.index_baselines_from(previous).contention.is_none());
    assert!(current.index_baselines_from(previous).escalations.is_none());
}

#[test]
fn unchanged_index_history_requires_every_measured_table_and_member() {
    let previous = before();
    let mut current = scan("2026-11-14T11:00:00Z", 0.0);
    let unchanged = current.index_baselines_from(&previous);
    assert!(unchanged.unchanged_escalations && unchanged.unchanged_locks);
    let mut extra = current.indexes[0].clone();
    extra.table = "returns".into();
    current.indexes.push(extra);
    let partial = current.index_baselines_from(&previous);
    assert!(!partial.unchanged_escalations && !partial.unchanged_locks);
    let counters = current.index_counters();
    let escalations = partial.escalations.unwrap();
    assert_eq!(escalations.since(&counters, "shop", "orders"), Some(0.0));
    assert_eq!(escalations.since(&counters, "shop", "returns"), None);
    let contention = partial.contention.unwrap();
    assert_eq!(contention.since(&counters, &current.indexes[0].base).unwrap().waits, 0.0);
    assert!(contention.since(&counters, &current.indexes[1].base).is_none());
}

#[test]
fn matching_members_on_another_engine_cannot_authorize_sql_server_index_counters() {
    let (mut previous, mut current) = (before(), after());
    for snapshot in [&mut previous, &mut current] {
        let foreign = culprit_portable_roster::engine_ids::POSTGRES;
        snapshot.server.engine = foreign.clone();
        snapshot.identity.as_mut().unwrap().engine = foreign.clone();
        counters(snapshot).source_owner.as_mut().unwrap().engine = foreign;
    }
    assert!(previous.same_database(&current));
    assert_uncomparable(&previous, &current);
}

#[test]
fn retained_index_counters_require_the_original_database_and_observation_time() {
    let (previous, current) = (before(), after());
    for change in ["database", "clock", "absent"] {
        let mut locks = current.index_baselines_from(&previous).contention.unwrap();
        let mut escalations = current.index_baselines_from(&previous).escalations.unwrap();
        for reference in [&mut locks.reference, &mut escalations.reference] {
            match change {
                "database" => reference.as_mut().unwrap().database.as_mut().unwrap().database = "other".into(),
                "clock" => reference.as_mut().unwrap().taken_at = current.taken_at.clone(),
                "absent" => *reference = None,
                _ => unreachable!(),
            }
        }
        let wait_delta = locks.since(&current.index_counters(), &current.indexes[0].base);
        let escalation_delta = escalations.since(&current.index_counters(), "shop", "orders");
        assert!(wait_delta.is_none() && escalation_delta.is_none(), "{change}");
    }
}

#[test]
fn a_member_switch_with_unknown_counter_ownership_cannot_create_recent_waits_or_escalations() {
    let mut previous = before();
    let mut current = after();
    // A separate pooled probe can report the same database and start time while these points came from A and B.
    current.server.started_at = previous.server.started_at.clone();
    for snapshot in [&mut previous, &mut current] {
        counters(snapshot).source_owner = None;
        counters(snapshot).reset = ResetMarker::Unknown;
    }
    assert!(previous.same_database(&current));
    assert_uncomparable(&previous, &current);
    assert_eq!(counters(&mut current).lock_escalations, 100.0, "the original positive point remains available");
    assert_eq!(counters(&mut current).lock_wait_ms(), 200.0);
}

#[test]
fn a_known_reset_without_a_native_member_and_a_native_member_without_a_reset_are_both_unproven() {
    for reset in [ResetMarker::At("2026-11-14T09:00:00Z".into()), ResetMarker::Generation("native-1".into())] {
        let (mut previous, mut current) = (before(), after());
        for snapshot in [&mut previous, &mut current] {
            counters(snapshot).source_owner = None;
            counters(snapshot).reset = reset.clone();
        }
        assert_uncomparable(&previous, &current);
    }
    let (mut previous, mut current) = (before(), after());
    counters(&mut previous).reset = ResetMarker::Unknown;
    counters(&mut current).reset = ResetMarker::Unknown;
    assert_uncomparable(&previous, &current);
}

#[test]
fn matching_native_member_and_counter_generation_establish_deltas_independently_of_probe_uptime() {
    for reset in [ResetMarker::At("2026-11-14T09:00:00Z".into()), ResetMarker::Generation("native-1".into())] {
        let (mut previous, mut current) = (before(), after());
        for snapshot in [&mut previous, &mut current] {
            counters(snapshot).reset = reset.clone();
            snapshot.server.started_at = None;
        }
        let contention = current.index_baselines_from(&previous).contention.unwrap();
        let delta = contention.since(&current.index_counters(), &current.indexes[0].base).unwrap();
        assert_eq!((delta.waits, delta.wait_ms), (100.0, 200.0));
        let escalations = current.index_baselines_from(&previous).escalations.unwrap();
        assert_eq!(escalations.since(&current.index_counters(), "shop", "orders"), Some(100.0));
    }
}

#[test]
fn an_equal_native_reset_cannot_be_after_the_earlier_counter_point() {
    let (mut previous, mut current) = (before(), after());
    for reset in ["2026-11-14T10:30:00Z", "2026-11-14T12:00:00Z"] {
        counters(&mut previous).reset = ResetMarker::At(reset.into());
        counters(&mut current).reset = ResetMarker::At(reset.into());
        assert_uncomparable(&previous, &current);
    }
    counters(&mut previous).reset = ResetMarker::At("2026-11-14T09:00:00Z".into());
    counters(&mut current).reset = counters(&mut previous).reset.clone();
    let mut locks = current.index_baselines_from(&previous).contention.unwrap();
    let mut escalations = current.index_baselines_from(&previous).escalations.unwrap();
    let future_reset = ResetMarker::At("2026-11-14T10:30:00Z".into());
    counters(&mut current).reset = future_reset.clone();
    locks.indexes.values_mut().for_each(|point| point.reset = future_reset.clone());
    escalations
        .tables
        .values_mut()
        .flat_map(|points| points.values_mut())
        .for_each(|point| point.reset = future_reset.clone());
    assert!(locks.since(&current.index_counters(), &current.indexes[0].base).is_none());
    assert_eq!(escalations.since(&current.index_counters(), "shop", "orders"), None);
    assert_eq!(counters(&mut current).lock_escalations, 100.0);
}

#[test]
fn a_changed_member_or_counter_generation_never_inherits_the_old_members_zero() {
    let previous = before();
    for changed in ["member", "generation", "owner-incarnation", "invalid-reset", "invalid-owner", "pool"] {
        let mut current = after();
        let point = counters(&mut current);
        match changed {
            "member" => point.source_owner = Some(owner("native-member-b")),
            "generation" => point.reset = ResetMarker::Generation("native-index-generation-2".into()),
            "owner-incarnation" => {
                point.source_owner.as_mut().unwrap().native =
                    NativeIdentity::new("native-member-a-private").qualified("epoch", "new");
            }
            "invalid-reset" => point.reset = ResetMarker::Generation(" ".into()),
            "invalid-owner" => point.source_owner.as_mut().unwrap().namespace.id.clear(),
            "pool" => point.source_owner.as_mut().unwrap().kind = SharedResourceKind::Pool,
            _ => unreachable!(),
        }
        assert_uncomparable(&previous, &current);
    }
}

#[test]
fn table_sums_cannot_hide_changed_index_membership_mixed_owners_or_an_individual_counter_reset() {
    let mut previous = scan("2026-11-14T10:00:00Z", 100.0);
    let mut second = previous.indexes[0].clone();
    second.name = "ix_other".into();
    second.contention_mut().unwrap().reset = ResetMarker::Generation("native-index-generation-2".into());
    previous.indexes.push(second);
    let mut current = previous.clone();
    current.taken_at = "2026-11-14T11:00:00Z".into();
    let baseline = current.index_baselines_from(&previous).escalations.unwrap();
    assert_eq!(baseline.since(&current.index_counters(), "shop", "orders"), Some(0.0));
    for changed in ["removed", "added", "renamed", "missing", "mixed", "reset", "offsetting-shrink", "duplicate"] {
        let mut changed_snapshot = current.clone();
        match changed {
            "removed" => {
                changed_snapshot.indexes.pop();
            }
            "added" => {
                let mut index = changed_snapshot.indexes[0].clone();
                index.name = "ix_new".into();
                changed_snapshot.indexes.push(index);
            }
            "renamed" => changed_snapshot.indexes[1].name = "ix_replacement".into(),
            "missing" => changed_snapshot.indexes[1].native = None,
            "mixed" => changed_snapshot.indexes[1].contention_mut().unwrap().source_owner = Some(owner("member-b")),
            "reset" => {
                changed_snapshot.indexes[1].contention_mut().unwrap().reset =
                    ResetMarker::Generation("new-index".into())
            }
            "offsetting-shrink" => {
                changed_snapshot.indexes[0].contention_mut().unwrap().lock_escalations = 0.0;
                changed_snapshot.indexes[1].contention_mut().unwrap().lock_escalations = 200.0;
            }
            "duplicate" => changed_snapshot.indexes[1].name = changed_snapshot.indexes[0].name.clone(),
            _ => unreachable!(),
        }
        assert_eq!(baseline.since(&changed_snapshot.index_counters(), "shop", "orders"), None, "{changed}");
        assert!(changed_snapshot.index_baselines_from(&previous).escalations.is_none(), "{changed}");
    }
}

#[test]
fn retained_baselines_revalidate_current_proof_and_never_accept_invalid_or_shrinking_counts() {
    let previous = scan("2026-11-14T10:00:00Z", 50.0);
    let current = after();
    let locks = current.index_baselines_from(&previous).contention.unwrap();
    let escalations = current.index_baselines_from(&previous).escalations.unwrap();
    for changed in ["owner", "unknown-reset", "shrink", "nan", "negative-component"] {
        let mut changed_snapshot = current.clone();
        let point = counters(&mut changed_snapshot);
        match changed {
            "owner" => point.source_owner = None,
            "unknown-reset" => point.reset = ResetMarker::Unknown,
            "shrink" => {
                point.row_lock_waits = 1.0;
                point.lock_escalations = 1.0;
            }
            "nan" => {
                point.row_lock_waits = f64::NAN;
                point.lock_escalations = f64::NAN;
            }
            "negative-component" => {
                point.page_lock_wait_ms = -1.0;
                point.lock_escalations = -1.0;
            }
            _ => unreachable!(),
        }
        assert!(
            locks.since(&changed_snapshot.index_counters(), &changed_snapshot.indexes[0].base).is_none(),
            "{changed}"
        );
        assert_eq!(escalations.since(&changed_snapshot.index_counters(), "shop", "orders"), None, "{changed}");
    }
}

#[test]
fn a_shared_scan_still_compares_its_index_counters() {
    let roster = culprit_portable_roster::builtin_roster();
    let previous = before();
    let mut current = after();
    current.mssql_mut().unwrap().contention_before = current.index_baselines_from(&previous).contention;
    current.mssql_mut().unwrap().escalations_before = current.index_baselines_from(&previous).escalations;
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &current)).unwrap();
    assert_eq!(
        shared
            .mssql()
            .unwrap()
            .contention_before
            .as_ref()
            .unwrap()
            .since(&shared.index_counters(), &shared.indexes[0].base)
            .unwrap()
            .waits,
        100.0
    );
    assert_eq!(
        shared.mssql().unwrap().escalations_before.as_ref().unwrap().since(&shared.index_counters(), "shop", "orders"),
        Some(100.0)
    );
    assert_eq!(counters(&mut current).source_owner, Some(owner("native-member-a-private")));
}

#[test]
fn a_digest_lets_escalations_start_only_at_a_report_that_it_can_compare() {
    let (previous, mut current) = (before(), after());
    let started = |snapshot: &SnapshotDraft| {
        let facts = snapshot.mssql().unwrap();
        assert_eq!(facts.escalations_before.is_some(), has_digest_start(snapshot));
        (facts.escalations_before.is_some(), facts.contention_before.is_some())
    };
    let known = current.index_baselines_from(&previous).contention;
    current.mssql_mut().unwrap().contention_before = known;
    start_digest_at(&mut current, Some(&previous));
    assert_eq!(started(&current), (true, true));
    let mut elsewhere = previous.clone();
    elsewhere.server.database = "another".into();
    elsewhere.identity.as_mut().unwrap().database = "another".into();
    for report in [Some(&elsewhere), None] {
        start_digest_at(&mut current, Some(&previous));
        start_digest_at(&mut current, report);
        assert_eq!(started(&current), (false, true), "a digest says nothing about lock waits, so their start stays");
    }
}
