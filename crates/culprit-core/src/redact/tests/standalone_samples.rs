//! A standalone native sample can be carried directly by a snapshot without an aggregate wrapper.
use super::{SnapshotDraft, redact_snapshot_in, stamp_snapshot_for_test};
use crate::{
    Observation, ObservationBody, ResolvedSnapshot,
    facts::{EngineFact, MysqlFact},
};
use culprit_model::{
    MeasurementScope, NativeIdentity,
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    native_counters::NativeCounterSet,
};
use culprit_mysql_knowledge::native_failures::error_log::MysqlErrorLogObservation;

const PRIVATE: &str = "sample-private-3bd72d";

fn assert_private_sample_is_withdrawn(row: Observation) {
    let mut snapshot: SnapshotDraft =
        serde_json::from_str(include_str!("../../../../../fixtures/mysql-demo.json")).unwrap();
    snapshot.observations.push(row);
    stamp_snapshot_for_test(&mut snapshot);
    let roster = culprit_portable_roster::builtin_roster();
    let share = |source| redact_snapshot_in(&ResolvedSnapshot::resolve(source, &roster).unwrap()).unwrap();
    let shared = share(&snapshot);
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(serde_json::to_string(&snapshot).unwrap().contains(PRIVATE));
    assert!(!wire.contains(PRIVATE), "a standalone sample exposed a private value");
    assert_eq!(wire, serde_json::to_string(&share(&shared)).unwrap());
}

fn error_sample() -> Observation {
    let row = MysqlErrorLogObservation {
        position: 0,
        logged_at: "2020-01-01T01:02:03.000001Z".into(),
        thread_id: Some("12".into()),
        priority: "Error".into(),
        error_code: None,
        subsystem: Some("Server".into()),
        message: Some(PRIVATE.into()),
    };
    Observation::engine_sample(
        "native-failures",
        row.key().unwrap(),
        EngineFact::Mysql(MysqlFact::MysqlErrorLog(Box::new(row))),
    )
}

#[test]
fn mysql_error_sample_does_not_publish_its_free_form_message() {
    let row = error_sample();
    assert!(row.is_valid_sample());
    assert_private_sample_is_withdrawn(row);
}

#[test]
fn a_malformed_sample_cannot_bypass_the_sharing_policy_by_failing_validation() {
    let mut row = error_sample();
    row.key.clear();
    assert!(!row.is_valid_sample());
    assert_private_sample_is_withdrawn(row);
}

#[test]
fn catalog_sample_does_not_publish_native_identifiers_or_open_properties() {
    let identity = NativeIdentity::new("table").qualified("server", PRIVATE);
    let sample = NativeCatalogCounters {
        catalog: NativeCatalogDefinition {
            identity: identity.clone(),
            object_type: "table".into(),
            properties: [("owner".into(), PRIVATE.into())].into(),
            definition: None,
            predicate: None,
        },
        counters: NativeCounterSet {
            identity,
            scope: MeasurementScope::Database,
            counters: vec![],
            properties: [("native_source".into(), PRIVATE.into())].into(),
            ratios: vec![],
            ratio_gaps: vec![],
        },
    };
    let row = Observation::sample(
        "tables",
        sample.catalog.key().unwrap(),
        ObservationBody::CatalogCounters(Box::new(sample)),
    );
    assert!(row.is_valid_sample());
    assert_private_sample_is_withdrawn(row);
}
