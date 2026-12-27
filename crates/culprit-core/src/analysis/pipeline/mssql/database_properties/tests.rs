use crate::SnapshotDraft as Snapshot;
use crate::analysis::pipeline::operational_reports;
use crate::test_support::{DATABASE_PROPERTIES, own_report};
use culprit_model::StateSourceCoverage;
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

fn properties(mut snapshot: Snapshot) -> serde_json::Value {
    let access = crate::analysis::test_engine_access(&snapshot);
    let sections = operational_reports::explain(&mut snapshot, access).unwrap();
    serde_json::to_value(own_report(&sections, DATABASE_PROPERTIES).unwrap()).unwrap()
}

#[test]
fn saved_and_shared_properties_give_the_same_report() {
    let mut snapshot: Snapshot =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let mut read = read();
    read.observation.as_mut().unwrap().collation = Some("Latin1_General_100_CI_AS".into());
    let point = read.observation.as_mut().unwrap();
    point.local_replica_role = Some(MssqlDatabaseReplicaRole::LocalAvailabilityGroup {
        source: MssqlDatabaseReplicaRoleSource::HadrDatabaseReplicaStates,
        observed_at: point.observed_at.clone(),
        replica_id: "91487244-730d-4b83-8e49-d482241c7288".into(),
        group_database_id: "71bd65c3-bd16-4d08-b5ae-d72e3bf2f6d4".into(),
        is_primary: Some(true),
    });
    culprit_mssql::facts::scan::set_database_properties(&mut snapshot, Some(Box::new(read))).unwrap();
    let before = properties(snapshot.clone());
    let restored: Snapshot = serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap();
    for copy in [restored, crate::test_support::shared(&snapshot)] {
        assert_eq!(before, properties(copy));
    }
}
