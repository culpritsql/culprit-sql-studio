use super::*;
use culprit_model::{
    coverage::StateSourceCoverage,
    identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
    plan::digest,
};
use culprit_postgres_knowledge::settings::cohort::PostgresSettingsFormat;
use culprit_protocol::{NativeReadContext, SourcePartition};

#[test]
fn ordinary_snapshot_public_context_cannot_restore_private_acquisition_authority() {
    let context = NativeReadContext {
        target: culprit_model::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::POSTGRES,
            "private-db-canary",
            "private-route.invalid",
            5432,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::POSTGRES,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("private-cluster-canary"),
                native: NativeIdentity::new("private-member-canary"),
            }),
            epoch: Some("private-process-canary".into()),
        },
        observed_from: "2026-11-01T00:00:00Z".into(),
        observed_until: "2026-11-01T00:00:01Z".into(),
        database_writable: Some(false),
    };
    let original = SourceObservation::snapshot_acquisition(
        StateSnapshotDescription {
            dataset: SnapshotDataset::Settings,
            observed_from: context.observed_from.clone(),
            observed_until: context.observed_until.clone(),
            records: 0,
            sources: vec![StateSourceCoverage::collected("pg_settings".into(), 0)],
        },
        Box::new(context.clone()),
        Some(NativeSettingsContext {
            format: PostgresSettingsFormat::PostgresSettings.into(),
            version: "180006".into(),
        }),
    );
    assert!(original.covers_request());
    let raw = serde_json::to_vec(&original).unwrap();
    let mut source = CollectionDescription {
        target: context.target.clone(),
        partition: context.partition.clone(),
        source: "pg_settings".into(),
        continuity: culprit_model::SourceContinuity::Unverified,
        observation: original.clone(),
    };
    let public = observation(&source).unwrap();
    assert_eq!(public["kind"], "snapshot-acquisition-context");
    assert_eq!(public["data"]["snapshot"], serde_json::to_value(original.snapshot().unwrap()).unwrap());
    assert_eq!(public["data"]["database_writable"], false);
    assert_eq!(public["data"]["settings_context"]["format"], "postgres-settings");
    assert_eq!(public["data"]["settings_context"]["version"], "180006");
    assert_eq!(public["data"]["acquisition_key"], digest(&serde_json::to_vec(&context).unwrap()));
    for private in [
        "private-db-canary",
        "private-route.invalid",
        "private-cluster-canary",
        "private-member-canary",
        "private-process-canary",
    ] {
        assert!(!public.to_string().contains(private));
    }
    assert!(serde_json::from_value::<SourceObservation>(public).is_err());
    let restored: SourceObservation = serde_json::from_slice(&raw).unwrap();
    assert_eq!(restored.snapshot_acquisition_context(), Some(&context));
    assert_eq!(serde_json::to_vec(&source.observation).unwrap(), raw, "curation cannot alter retained originals");
    let pending = SourceObservation::paged_acquisition(
        PagedSnapshotDescription {
            dataset: SnapshotDataset::Settings,
            observed_from: context.observed_from.clone(),
            sources: vec!["pg_settings".into()],
        },
        Box::new(context),
        Some(NativeSettingsContext {
            format: PostgresSettingsFormat::PostgresSettings.into(),
            version: "180006".into(),
        }),
    );
    source.observation = pending;
    assert!(observation(&source).is_err());
    assert!(source.observation.snapshot_acquisition_context().is_none());
}
