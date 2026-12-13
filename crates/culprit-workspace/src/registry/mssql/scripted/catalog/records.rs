//! Core union identity, definition versioning, export redaction, and roster admission for streamed catalog facts.

use super::*;
use culprit_model::{
    CaptureIdentity,
    coverage::StateSourceCoverage,
    plan::{DefinitionPayload, digest},
    time::SourceContinuity,
};
use culprit_protocol::{SourcePartition, SourceShutdown};

async fn stream_one(read: CatalogRead, row: NativeRow) -> TelemetryRecord {
    let (mut source, _) = azure_catalog_source(read, row, true, true, Default::default());
    source.describe().await.unwrap();
    let CollectionRead::Page { mut records, next_cursor } =
        source.read_page(catalog_dataset(read).stream(), None).await.unwrap()
    else {
        panic!("catalog page")
    };
    assert!(next_cursor.is_none());
    assert_eq!(records.len(), 1);
    source.finish().await.unwrap();
    assert_eq!(source.close().await, SourceShutdown::Quiescent);
    records.remove(0)
}

#[tokio::test]
async fn index_observation_rejects_alternate_row_key_in_one_capture() {
    let TelemetryRecord::Operational(mut observation) =
        stream_one(CatalogRead::Indexes, native::row(CatalogRead::Indexes)).await
    else {
        panic!("operational index")
    };
    assert!(observation.is_valid());
    observation.key = digest(b"a different index");
    assert!(!observation.is_valid(), "an alternate row key cannot duplicate one native index in the same capture");
}

#[tokio::test]
async fn partition_definition_version_tracks_value_fingerprint_and_masks_the_date_payload() {
    let TelemetryRecord::ObjectDefinition(record) =
        stream_one(CatalogRead::Partitions, native::row(CatalogRead::Partitions)).await
    else {
        panic!("partition definition")
    };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlPartitionBoundary(boundary),
    )) = &record.fact
    else {
        panic!("partition boundary")
    };
    let mut changed = boundary.as_ref().clone();
    changed.native_value_sha256 = Some("b".repeat(64));
    let revised = ObjectDefinitionRecord::new(
        record.source.clone(),
        ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlPartitionBoundary(Box::new(changed)),
        )),
    )
    .unwrap();
    assert_eq!(record.key, revised.key);
    assert_ne!(record.version, revised.version);
    assert!(boundary.boundary_on_right);
    assert!(boundary.native_value_sha256.as_ref().is_some_and(|value| value.len() == 64));
    let DefinitionPayload::Available { text, .. } = record.fact.definition_payloads().next().unwrap().payload else {
        panic!("date bound")
    };
    assert!(!text.contains("2026-11-10T00:00:00.1234567"));
    assert_eq!(text, "'?'");
}

#[tokio::test]
async fn column_definition_versions_track_native_literal_changes_after_redaction() {
    let TelemetryRecord::ObjectDefinition(first) =
        stream_one(CatalogRead::Columns, native::row(CatalogRead::Columns)).await
    else {
        panic!("column definition")
    };
    let serialized = serde_json::to_string(&first).unwrap();
    assert!(!serialized.contains("private-owner"));
    let changed = replace(
        &native::row(CatalogRead::Columns),
        &[("default_value", Val::Text("(N'another-owner')".into())), ("default_bytes", Val::Int(36))],
    );
    let TelemetryRecord::ObjectDefinition(second) = stream_one(CatalogRead::Columns, changed).await else {
        panic!("column definition")
    };
    assert_eq!(first.key, second.key);
    assert_ne!(first.version, second.version, "native literal changes are a different definition even after redaction");
}

#[tokio::test]
async fn check_constraint_definition_versions_track_literal_changes_after_redaction() {
    let TelemetryRecord::ObjectDefinition(first) =
        stream_one(CatalogRead::CheckConstraints, native::row(CatalogRead::CheckConstraints)).await
    else {
        panic!("check definition")
    };
    let DefinitionPayload::Available { text, .. } = first.fact.definition_payloads().next().unwrap().payload else {
        panic!("bounded definition")
    };
    assert!(!text.contains("42"));
    let changed = replace(
        &native::row(CatalogRead::CheckConstraints),
        &[("definition_value", Val::Text("([amount]>=(43))".into()))],
    );
    let TelemetryRecord::ObjectDefinition(second) = stream_one(CatalogRead::CheckConstraints, changed).await else {
        panic!("check definition")
    };
    assert_eq!(first.key, second.key);
    assert_ne!(first.version, second.version);
}

#[tokio::test]
async fn trigger_definition_version_tracks_disabled_flag_changes_with_same_key() {
    let TelemetryRecord::ObjectDefinition(record) =
        stream_one(CatalogRead::Triggers, native::row(CatalogRead::Triggers)).await
    else {
        panic!("trigger definition")
    };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlDmlTrigger(trigger),
    )) = &record.fact
    else {
        panic!("trigger")
    };
    let mut disabled = trigger.as_ref().clone();
    disabled.disabled = true;
    let changed = ObjectDefinitionRecord::new(
        record.source.clone(),
        ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlDmlTrigger(Box::new(disabled)),
        )),
    )
    .unwrap();
    assert_eq!(record.key, changed.key);
    assert_ne!(record.version, changed.version);
}

#[tokio::test]
async fn foreign_key_definitions_keep_object_identity_while_versions_follow_native_properties() {
    let TelemetryRecord::ObjectDefinition(first) =
        stream_one(CatalogRead::ForeignKeys, native::row(CatalogRead::ForeignKeys)).await
    else {
        panic!("foreign key definition")
    };
    assert!(first.is_valid());
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlForeignKey(native),
    )) = &first.fact
    else {
        panic!("foreign key")
    };
    let mut changed = native.as_ref().clone();
    changed.disabled = false;
    let second = ObjectDefinitionRecord::new(
        first.source.clone(),
        ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlForeignKey(Box::new(changed)),
        )),
    )
    .unwrap();
    assert_eq!(first.key, second.key);
    assert_ne!(first.version, second.version);
    let mut corrupt = first;
    corrupt.version = second.version;
    assert!(!corrupt.is_valid());
}

#[tokio::test]
async fn foreign_key_definition_replay_keeps_ids_but_conflicting_versions_cannot_be_two_objects_in_one_capture() {
    let roster = culprit_portable_roster::builtin_roster();
    let source = CollectionDescription {
        partition: SourcePartition::Target,
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "db",
            "fixture.invalid",
            1433,
            None,
        )
        .into(),
        source: "foreign-key-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::ForeignKeys,
            observed_from: "2026-11-10T08:00:00Z".into(),
            observed_until: "2026-11-10T08:00:01Z".into(),
            records: 1,
            sources: vec![StateSourceCoverage::collected("foreign_keys".into(), 1)],
        }),
    };
    let record = stream_one(CatalogRead::ForeignKeys, native::row(CatalogRead::ForeignKeys)).await;
    let TelemetryRecord::ObjectDefinition(definition) = &record else { panic!("foreign key definition") };
    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlForeignKey(fact),
    )) = &definition.fact
    else {
        panic!("foreign key")
    };
    let first = ExportedRecord::new_in(
        &source,
        &CaptureIdentity { observation_id: "first".into(), revision: None },
        record.clone(),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    let replay = ExportedRecord::new_in(
        &source,
        &CaptureIdentity { observation_id: "second".into(), revision: None },
        record.clone(),
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    assert_eq!(first.record_id, replay.record_id);
    let mut changed = fact.as_ref().clone();
    changed.disabled = false;
    let version = TelemetryRecord::ObjectDefinition(
        ObjectDefinitionRecord::new(
            definition.source.clone(),
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                culprit_core::facts::MssqlFact::MssqlForeignKey(Box::new(changed)),
            )),
        )
        .unwrap(),
    );
    assert_eq!(
        record.native_identity(),
        version.native_identity(),
        "one object has one current definition per observation"
    );
    let changed = ExportedRecord::new_in(
        &source,
        &CaptureIdentity { observation_id: "second".into(), revision: None },
        version,
        roster.require(&source.target.engine()).unwrap(),
    )
    .unwrap();
    assert_ne!(first.record_id, changed.record_id);
}

#[tokio::test]
async fn decoded_foreign_key_cannot_replay_with_a_parent_from_another_native_database() {
    let roster = culprit_portable_roster::builtin_roster();
    let TelemetryRecord::ObjectDefinition(original) =
        stream_one(CatalogRead::ForeignKeys, native::row(CatalogRead::ForeignKeys)).await
    else {
        panic!("foreign key definition")
    };
    let bytes = serde_json::to_vec(&original).unwrap();
    let restored: ObjectDefinitionRecord = serde_json::from_slice(&bytes).unwrap();
    roster.admit_value(&restored).unwrap();
    assert_eq!(serde_json::to_vec(&restored).unwrap(), bytes);

    let ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlForeignKey(raw),
    )) = &original.fact
    else {
        panic!("foreign key")
    };
    let mut foreign_parent = raw.as_ref().clone();
    foreign_parent.parent.database_id += 1;
    let contradictory = ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
        culprit_core::facts::MssqlFact::MssqlForeignKey(Box::new(foreign_parent)),
    ));
    assert!(roster.admit_value(&contradictory).is_err());
    assert!(ObjectDefinitionRecord::new("foreign_keys".into(), contradictory).is_err());
}
