use super::{explain, t};
use crate::SnapshotDraft as Snapshot;
use culprit_model::coverage::SourceState;

fn snapshot() -> Snapshot {
    let read = crate::analysis::connection_outcomes::tests::snapshot(180000);
    let mut snapshot = crate::analysis::waits::snapshot_with(culprit_portable_roster::engine_ids::POSTGRES);
    snapshot.server.database = "fixture".into();
    snapshot.bind_identity(read.target.database().unwrap().clone());
    snapshot.pressure.get_or_insert_default().native.connection_outcomes = Some(Box::new(read));
    snapshot
}

#[test]
fn unknown_outer_identity_preserves_an_unverified_independent_view_of_exact_native_positives() {
    let mut snapshot = snapshot();
    snapshot.identity = None;
    let report = explain(&mut snapshot).unwrap();
    assert_eq!((report.native_rows, report.observed_rows), (1, 1));
    assert_eq!(report.sources[0].state, SourceState::Collected);
    assert_eq!(
        report.entries[0].metrics[0].value,
        Some(culprit_model::runtime_measurement::MeasurementValue::Integer("9007199254740993".into()))
    );
    assert!(report.limitations.contains(&t!("view.observations.limit.namespace")));
    let read = snapshot.pressure.as_ref().unwrap().native.connection_outcomes.as_ref().unwrap();
    assert!(!snapshot.compare_target_namespace(&read.target).allows_comparison());
}

#[test]
fn conflicting_database_engine_or_known_incarnation_cannot_be_explained_as_this_scan() {
    for change in ["database", "engine", "incarnation"] {
        let mut snapshot = snapshot();
        match change {
            "database" => snapshot.server.database = "another".into(),
            "engine" => snapshot.server.engine = culprit_portable_roster::engine_ids::MYSQL,
            "incarnation" => {
                let read = snapshot.pressure.as_mut().unwrap().native.connection_outcomes.as_mut().unwrap();
                let culprit_protocol::CollectionTarget::Database(database) = &mut read.target else { unreachable!() };
                database.incarnation = Some("captured-db".into());
                snapshot.identity.as_mut().unwrap().incarnation = Some("other-native-db".into());
            }
            _ => unreachable!(),
        }
        assert!(explain(&mut snapshot).is_none(), "{change}");
        assert_eq!(
            snapshot.pressure.as_ref().unwrap().native.connection_outcomes.as_ref().unwrap().observations.len(),
            1,
            "raw input retained"
        );
    }
}
