//! A standalone native sample can be carried directly by a snapshot without an aggregate wrapper.
use super::{SnapshotDraft, redact_snapshot_in};
use crate::{Observation, ObservationBody, ResolvedSnapshot, facts::EngineFact};
use culprit_check_kit::incident_limit::FailureWeight;
use culprit_model::{
    MeasurementScope, NativeIdentity,
    catalog::{NativeCatalogCounters, NativeCatalogDefinition},
    coverage::sources::NATIVE_FAILURES,
    native_counters::NativeCounterSet,
};
use culprit_mysql_knowledge::facts::{MysqlFact, scan};
use culprit_mysql_knowledge::native_failures::error_log::{MysqlErrorLogObservation, MysqlErrorLogSnapshot};
use culprit_protocol::declared_reads::ReadRow;

const PRIVATE: &str = "sample-private-3bd72d";

fn mysql_snapshot() -> SnapshotDraft {
    serde_json::from_str(include_str!("../../../../../fixtures/mysql-demo.json")).unwrap()
}

fn share(snapshot: &SnapshotDraft) -> SnapshotDraft {
    let roster = culprit_portable_roster::builtin_roster();
    redact_snapshot_in(&ResolvedSnapshot::resolve(snapshot, &roster).unwrap()).unwrap()
}

fn assert_private_sample_is_withdrawn(row: Observation) {
    let mut snapshot = mysql_snapshot();
    snapshot.observations.push(row);
    let shared = share(&snapshot);
    let wire = serde_json::to_string(&shared).unwrap();
    assert!(serde_json::to_string(&snapshot).unwrap().contains(PRIVATE));
    assert!(!wire.contains(PRIVATE), "a standalone sample exposed a private value");
    assert_eq!(wire, serde_json::to_string(&share(&shared)).unwrap());
}

fn error_row() -> MysqlErrorLogObservation {
    MysqlErrorLogObservation {
        position: 0,
        logged_at: "2020-01-01T01:02:03.000001Z".into(),
        thread_id: Some("12".into()),
        priority: "Error".into(),
        error_code: Some("MY-012519".into()),
        subsystem: Some("Server".into()),
        message: Some(PRIVATE.into()),
    }
}

fn error_sample() -> Observation {
    let row = error_row();
    Observation::engine_sample(
        NATIVE_FAILURES,
        row.key().unwrap(),
        EngineFact::Mysql(MysqlFact::MysqlErrorLog(Box::new(row))),
    )
}

#[test]
fn a_bare_row_does_not_hide_the_owning_reads_redacted_failure_evidence() {
    let mut snapshot = mysql_snapshot();
    let read = MysqlErrorLogSnapshot::from_observations(
        NATIVE_FAILURES.into(),
        "2020-01-01T01:02:03Z".into(),
        "2020-01-01T01:02:04Z".into(),
        None,
        vec![error_row()],
    )
    .unwrap();
    scan::set_error_log(&mut snapshot, Some(read)).unwrap();
    snapshot.observations.push(error_sample());

    let shared = share(&snapshot);
    let read = scan::error_log(&shared).expect("the owning read remains available");
    assert!(read.is_valid());
    assert_eq!(read.observations.len(), 1);
    assert!(matches!(read.observations[0].incident_weight(), Some(FailureWeight::Once(_))));
    assert_eq!(read.observations[0].message, None);
    assert!(!serde_json::to_string(&shared).unwrap().contains(PRIVATE));
    assert_eq!(scan::error_log(&snapshot).unwrap().observations, [error_row()]);
}

#[test]
fn mysql_error_sample_does_not_publish_its_free_form_message() {
    let row = error_sample();
    assert!(row.is_valid_sample());
    assert_private_sample_is_withdrawn(row);
}

#[test]
fn a_server_failure_cannot_be_relabelled_as_database_evidence_for_sharing() {
    let row = error_sample();
    assert_eq!(row.scope, MeasurementScope::Server);
    let relabelled = row.with_scope(MeasurementScope::Database);
    assert!(!relabelled.is_valid_sample());
    assert_private_sample_is_withdrawn(relabelled);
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
            digests: Default::default(),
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

#[test]
fn sharing_projects_posture_coverage_without_provider_error_text() {
    let mut snapshot = mysql_snapshot();
    let posture = culprit_model::posture::PostureSnapshot {
        coverage_notes: vec![
            culprit_model::LocalizedText::engine(format!("provider diagnostic includes {PRIVATE}")),
            culprit_model::message!("engine.events.cloud_unavailable", error = PRIVATE).into(),
        ],
        tls_enforced: Some(false),
        backup_retention_days: Some(0),
        ..Default::default()
    };
    snapshot.set_posture(Some(Box::new(posture.clone())));
    let shared = share(&snapshot);
    let public = shared.posture().unwrap();
    assert_eq!(public.tls_enforced, Some(false));
    assert_eq!(public.backup_retention_days, Some(0));
    let omitted = culprit_model::message!("core.redact.collection_omitted");
    let ours = culprit_model::message!("engine.events.cloud_unavailable", error = culprit_model::REDACTED_PLACEHOLDER);
    let notes: Vec<_> = public.coverage_notes.iter().map(|note| note.text()).collect();
    assert_eq!(notes, [omitted.render(), ours.render()]);
    assert!(!serde_json::to_string(&shared).unwrap().contains(PRIVATE));
    assert_eq!(snapshot.posture(), Some(&posture));
    assert_eq!(share(&shared).posture(), Some(public));
}
