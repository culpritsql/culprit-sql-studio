use culprit_core::telemetry::*;
use culprit_model::{
    CaptureIdentity, CaptureRevision, coverage::StateSourceCoverage, plan::digest, time::SourceContinuity,
};
pub(super) use culprit_postgres_provider::native_test_support::{inspection, scripted::*};
use culprit_protocol::{ActivityPopulation, ActivitySnapshotDescription, DiagnosticEvidenceRef, SourcePartition};
/// A dataset that only another engine has.
pub(crate) fn foreign_dataset(engine: &str, name: &str) -> SnapshotDataset {
    serde_json::from_value(serde_json::json!({ engine: name })).unwrap()
}
pub(crate) fn original_source() -> CollectionDescription {
    CollectionDescription {
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "shop",
            "fixture.invalid",
            9,
            None,
        )
        .into(),
        partition: SourcePartition::Target,
        source: "pg_stat_activity".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_activity(ActivitySnapshotDescription {
            epoch: Some("original-source-epoch".into()),
            database_writable: Some(true),
            observed_from: "2026-11-15T09:59:59Z".into(),
            observed_until: "2026-11-15T09:59:59Z".into(),
            at: "2026-11-15T09:59:59Z".into(),
            scope: culprit_model::MeasurementScope::Database,
            population: ActivityPopulation::ClientBackends,
            native_rows: 1,
            counted: Default::default(),
            observations: 1,
            coverage: StateSourceCoverage::collected("pg_stat_activity".into(), 1),
        }),
    }
}
pub(crate) fn original_focus() -> ActivityRequestFocus {
    let original = culprit_core::telemetry::family_activity::bind_locked_point(
        inspection::decode_row(actor(BACKEND, REQUEST), "16384").unwrap().facts.unwrap(),
    );
    focus_from(&original_source(), original)
}

pub(crate) fn focus_from(source: &CollectionDescription, original: ActivityObservation) -> ActivityRequestFocus {
    let roster = inspection::roster();
    let snapshot = source.observation.activity().unwrap();
    let capture = CaptureIdentity {
        observation_id: "original-maintenance".into(),
        revision: Some(CaptureRevision {
            outbox_id: digest(b"maintenance parent outbox"),
            owner_epoch: "1".into(),
            sequence: "1".into(),
        }),
    };
    let exported = ExportedRecord::new_in(
        source,
        &capture,
        original.clone().into(),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let parent =
        DiagnosticEvidenceRef::from_export(source, &digest(b"maintenance parent manifest"), &exported, 0).unwrap();
    let focus = ActivityRequestFocus {
        parent,
        target: source.target.clone(),
        partition: source.partition.clone(),
        database_writable: snapshot.database_writable,
        source: source.source.clone(),
        epoch: snapshot.epoch.clone().unwrap(),
        original_observed_at: snapshot.at.clone(),
        statement_identity: original.statement_identity.clone(),
        original,
    };
    assert!(focus.is_valid());
    focus
}
