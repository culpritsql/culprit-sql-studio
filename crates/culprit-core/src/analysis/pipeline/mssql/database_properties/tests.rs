use super::snapshot_report;
use crate::SnapshotDraft as Snapshot;
use culprit_model::StateSourceCoverage;
use culprit_model::coverage::SourceState;
use culprit_mssql::catalog::database_properties::{
    DATABASE_PROPERTIES_SOURCE, DatabasePropertiesObservation, DatabasePropertiesRead, MssqlDatabaseReplicaRole,
    MssqlDatabaseReplicaRoleSource,
};
use culprit_protocol::ObservationReadContext;

fn read() -> DatabasePropertiesRead {
    let point: DatabasePropertiesObservation = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/database-properties.native.json"
    )))
    .unwrap();
    DatabasePropertiesRead {
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "sample",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        context: ObservationReadContext::Collector {
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
        },
        source: StateSourceCoverage::collected(DATABASE_PROPERTIES_SOURCE.into(), 1),
        observation: Some(Box::new(point)),
        read_complete: true,
    }
}
#[test]
fn persisted_raw_properties_reanalyze_to_the_same_report_and_sharing_keeps_an_explicit_gap() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let mut read = read();
    read.observation.as_mut().unwrap().collation = Some("private-collation-canary".into());
    let point = read.observation.as_mut().unwrap();
    point.local_replica_role = Some(MssqlDatabaseReplicaRole::LocalAvailabilityGroup {
        source: MssqlDatabaseReplicaRoleSource::HadrDatabaseReplicaStates,
        observed_at: point.observed_at.clone(),
        replica_id: "91487244-730d-4b83-8e49-d482241c7288".into(),
        group_database_id: "71bd65c3-bd16-4d08-b5ae-d72e3bf2f6d4".into(),
        is_primary: Some(true),
    });
    crate::facts::mssql::set_database_properties(&mut snapshot, Some(Box::new(read))).unwrap();
    let before = snapshot_report(&snapshot, crate::analysis::test_engine_access(&snapshot)).unwrap().unwrap();
    let restored: Snapshot = serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    let after = snapshot_report(&restored, crate::analysis::test_engine_access(&restored)).unwrap().unwrap();
    assert_eq!(serde_json::to_value(before).unwrap(), serde_json::to_value(after).unwrap());
    let shared = {
        let snapshot: &crate::SnapshotDraft = &snapshot;
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        crate::redact::redact_snapshot_in(&crate::ResolvedSnapshot::resolve(snapshot, &roster).unwrap()).unwrap()
    };
    assert!(crate::facts::mssql::database_properties(&shared).is_none());
    assert!(!serde_json::to_string(&shared).unwrap().contains("private-collation-canary"));
    assert!(!serde_json::to_string(&shared).unwrap().contains("91487244-730d-4b83-8e49-d482241c7288"));
    let shared_report = snapshot_report(&shared, crate::analysis::test_engine_access(&shared)).unwrap().unwrap();
    assert_eq!(shared_report.source_state, Some(SourceState::Unavailable));
    assert!(shared_report.fields.is_empty());
}
