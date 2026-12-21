use super::{CollectionDescription, table_memory_context, table_memory_point_fits_source};
use crate::telemetry::CollectionSelection;
use crate::telemetry::SnapshotInput;
use crate::telemetry::{
    CapturedOperationalRead, CollectionRequest, ExportedRecord, FocusedRecipeKind, RecipeSelector,
    RecordedOperationalRead, SourceObservation, StateSnapshotDescription, TelemetryRecord,
};
use crate::telemetry::{NativeDataset, SnapshotDataset};
use culprit_model::SharedResourceKind;
use culprit_model::{
    CaptureIdentity, CaptureRevision, NativeIdentity, SharedResourceIdentity, SourceContinuity, StateSourceCoverage,
};
use culprit_model::{error_detail::DeliveryProblem, plan::digest};
use culprit_mssql::operations::table_memory::{MSSQL_TABLE_MEMORY_SOURCE, MssqlTableMemory};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_mssql_portable::reports::table_memory::MssqlTableMemoryMetadata;
use culprit_protocol::capture_history::MAX_RECORDED_OPERATIONAL_READS;
use culprit_protocol::captured_snapshot::CapturedSnapshotPosition;
use culprit_protocol::{CollectionBudget, CollectionStop, CollectionTarget, SourcePartition};
use culprit_protocol::{CollectionSubject, DiagnosticCaptureRef};
fn target() -> MssqlObjectIdentity {
    MssqlObjectIdentity { database_id: 7, object_id: 100, created_without_offset: "2019-01-01T00:00:00.0000000".into() }
}
fn point() -> MssqlTableMemory {
    MssqlTableMemory {
        table: target(),
        observed_at: "2020-01-01T00:00:00.5Z".into(),
        allocated_table_kibibytes: Some("9007199254740993".into()),
        used_table_kibibytes: Some("0".into()),
        allocated_indexes_kibibytes: None,
        used_indexes_kibibytes: Some("4".into()),
    }
}
fn source() -> CollectionDescription {
    CollectionDescription {
        target: culprit_model::identity::DatabaseIdentity::server(
            culprit_portable_roster::engine_ids::MSSQL,
            "owned-db",
            "original.invalid",
            1433,
            None,
        )
        .into(),
        partition: SourcePartition::InstanceLocal {
            member: Some(SharedResourceIdentity {
                engine: culprit_portable_roster::engine_ids::MSSQL,
                kind: SharedResourceKind::Instance,
                namespace: NativeIdentity::new("machine"),
                native: NativeIdentity::new("member"),
            }),
            epoch: Some("original-process-and-database".into()),
        },
        source: MSSQL_TABLE_MEMORY_SOURCE.into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::engine_snapshot(
            StateSnapshotDescription {
                dataset: SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory)),
                observed_from: "2020-01-01T00:00:00Z".into(),
                observed_until: "2020-01-01T00:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(MSSQL_TABLE_MEMORY_SOURCE.into(), 1)],
            },
            crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope {
                target: Box::new(target()),
                database_writable: true,
                metadata: Box::new(MssqlTableMemoryMetadata {
                    observed_at: point().observed_at,
                    schema: "dbo".into(),
                    name: "Hot".into(),
                    memory_optimized: Some(true),
                    xtp_supported: Some(true),
                    dmv_permission: Some(true),
                    metadata_visible: Some(true),
                    layout_available: true,
                }),
            }),
        ),
    }
}
#[test]
fn independent_native_kibibytes_preserve_wide_zero_null_and_capture_identity() {
    let roster = culprit_portable_roster::builtin_roster();
    let point = point();
    let source = source();
    assert!(point.is_valid());
    assert!(table_memory_point_fits_source(&point, &source));
    assert_eq!(serde_json::from_value::<MssqlTableMemory>(serde_json::to_value(&point).unwrap()).unwrap(), point);
    let row = TelemetryRecord::Operational(crate::Observation::sample(
        MSSQL_TABLE_MEMORY_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlTableMemory(
            Box::new(point.clone()),
        ))),
    ));
    let original = ExportedRecord::new_in(
        &source,
        &CaptureIdentity { observation_id: "original".into(), revision: None },
        row.clone(),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    let later = ExportedRecord::new_in(
        &source,
        &CaptureIdentity { observation_id: "later".into(), revision: None },
        row,
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    assert_ne!(original.record_id, later.record_id);
    assert_eq!(point.allocated_table_kibibytes.as_deref(), Some("9007199254740993"));
    assert_eq!(point.used_table_kibibytes.as_deref(), Some("0"));
    assert_eq!(point.allocated_indexes_kibibytes, None);
    // Independent gauges do not manufacture an atomic allocated/used relationship.
    let mut independently_sampled = point;
    independently_sampled.allocated_indexes_kibibytes = Some("1".into());
    assert!(independently_sampled.is_valid());
}
#[test]
fn required_nullable_measurements_and_native_feature_facts_cannot_be_defaulted() {
    for field in
        ["allocated_table_kibibytes", "used_table_kibibytes", "allocated_indexes_kibibytes", "used_indexes_kibibytes"]
    {
        let mut json = serde_json::to_value(point()).unwrap();
        json.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<MssqlTableMemory>(json).is_err(), "{field}");
    }
    let SourceObservation::Snapshot {
        header: None,
        scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope { metadata, .. })),
        ..
    } = source().observation
    else {
        panic!()
    };
    for field in ["memory_optimized", "xtp_supported", "dmv_permission", "metadata_visible"] {
        let mut json = serde_json::to_value(&metadata).unwrap();
        json.as_object_mut().unwrap().remove(field);
        assert!(serde_json::from_value::<MssqlTableMemoryMetadata>(json).is_err(), "{field}");
    }
    for value in ["-1", "01", "1.5", "9223372036854775808"] {
        let mut point = point();
        point.used_table_kibibytes = Some(value.into());
        assert!(!point.is_valid(), "{value}");
        assert!(point.key().is_err());
    }
}
#[test]
fn selected_header_rejects_wrong_object_source_native_owner_and_clock() {
    let roster = culprit_portable_roster::builtin_roster();
    for change in [
        "object",
        "database",
        "creation",
        "source",
        "scope",
        "epoch",
        "engine",
        "dataset",
        "time",
        "metadata-time",
        "feature",
        "permission",
    ] {
        let mut source = source();
        match change {
            "source" => source.source = "other".into(),
            "scope" => source.partition = SourcePartition::Target,
            "epoch" => source.partition = SourcePartition::InstanceLocal { member: None, epoch: None },
            "engine" => {
                let CollectionTarget::Database(db) = &mut source.target else { panic!() };
                db.engine = culprit_portable_roster::engine_ids::POSTGRES;
            }
            _ => {
                let SourceObservation::Snapshot {
                    snapshot,
                    header: None,
                    scope:
                        Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope {
                            target,
                            metadata,
                            ..
                        })),
                } = &mut source.observation
                else {
                    panic!()
                };
                match change {
                    "object" => target.object_id += 1,
                    "database" => target.database_id += 1,
                    "creation" => target.created_without_offset = "2020-01-01T00:00:00.0000000".into(),
                    "dataset" => snapshot.dataset = SnapshotDataset::Tables,
                    "time" => snapshot.observed_until = snapshot.observed_from.clone(),
                    "metadata-time" => metadata.observed_at = "2020-01-01T00:00:00.4Z".into(),
                    "feature" => metadata.memory_optimized = None,
                    _ => metadata.dmv_permission = Some(false),
                }
            }
        }
        assert!(!table_memory_point_fits_source(&point(), &source), "{change}");
        let row = TelemetryRecord::Operational(crate::Observation::sample(
            MSSQL_TABLE_MEMORY_SOURCE,
            point().key().unwrap(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlTableMemory(
                Box::new(point()),
            ))),
        ));
        assert!(
            ExportedRecord::new_in(
                &source,
                &CaptureIdentity { observation_id: "original".into(), revision: None },
                row,
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err(),
            "{change}"
        );
    }
}
#[test]
fn native_selection_is_explicit_and_does_not_widen_generic_snapshot_or_subject_admission() {
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: crate::facts::mssql::table_memory_selection(Box::new(target())),
        budget: CollectionBudget::default(),
    };
    assert!(request.validate().is_ok());
    assert!(
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(
            culprit_mssql_portable::capture::MssqlFocusedRecipeKind::TableMemory
        ))
        .matches(&request)
    );
    assert!(!RecipeSelector::Collection(request.collection()).matches(&request));
    let mut generic = request.clone();
    generic.selection =
        CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory)));
    assert!(generic.validate().is_err());
    let mut changed = request;
    let CollectionSelection::Snapshot { input: Some(SnapshotInput::Target(target_fact)), .. } = &mut changed.selection
    else {
        panic!()
    };
    let crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemorySelection(target)) = target_fact.as_mut()
    else {
        panic!()
    };
    target.object_id = 0;
    assert!(changed.validate().is_err());
}
#[test]
fn missing_permission_and_unsupported_metadata_preserve_a_valid_unavailable_header_without_quantities() {
    for flag in ["permission", "feature", "unknown", "layout"] {
        let mut source = source();
        let SourceObservation::Snapshot {
            snapshot,
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope { metadata, .. })),
        } = &mut source.observation
        else {
            panic!()
        };
        snapshot.records = 0;
        snapshot.sources = vec![StateSourceCoverage::unavailable(
            MSSQL_TABLE_MEMORY_SOURCE.into(),
            culprit_model::error::ErrorCode::PermissionDenied,
            None,
        )];
        match flag {
            "permission" => metadata.dmv_permission = Some(false),
            "feature" => metadata.xtp_supported = Some(false),
            "unknown" => metadata.memory_optimized = None,
            _ => metadata.layout_available = false,
        }
        assert!(table_memory_context(&source).is_ok(), "{flag}");
        assert!(source.partition_is_consistent(), "{flag}");
        assert!(!table_memory_point_fits_source(&point(), &source), "{flag}");
    }
}

fn captured(source: CollectionDescription, point: MssqlTableMemory, id: &str) -> CapturedOperationalRead {
    let roster = culprit_portable_roster::builtin_roster();
    let identity = CaptureIdentity {
        observation_id: id.repeat(32),
        revision: Some(CaptureRevision { outbox_id: "b".repeat(32), owner_epoch: "3".into(), sequence: "4".into() }),
    };
    let capture = DiagnosticCaptureRef {
        capture: identity.clone(),
        manifest_sha256: digest(id.as_bytes()),
        source_scope_id: source.captured_range().unwrap().scope_id,
    };
    let row = crate::Observation::sample(
        MSSQL_TABLE_MEMORY_SOURCE,
        point.key().unwrap(),
        crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlTableMemory(
            Box::new(point),
        ))),
    );
    let exported = ExportedRecord::new_in(
        &source,
        &identity,
        TelemetryRecord::Operational(row.clone()),
        crate::test_support::engine(&roster, &source.target.engine()),
    )
    .unwrap();
    crate::telemetry::VerifiedOperationalRead::captured(
        source,
        capture,
        vec![CapturedSnapshotPosition::from_export(&exported, 0).unwrap()],
        vec![row],
        true,
    )
    .unwrap()
    .into_read()
}
#[test]
fn original_collection_coexists_by_native_object_generation_member_and_capture_and_refuses_conflicts() {
    let first = captured(source(), point(), "a");
    let mut originals = Vec::new();
    RecordedOperationalRead::append(&mut originals, Box::new(first.clone())).unwrap();
    RecordedOperationalRead::append(&mut originals, Box::new(first.clone())).unwrap();
    assert_eq!(originals.len(), 1);
    for (id, change) in [("c", "same-object"), ("d", "new-object"), ("e", "recreated-object"), ("f", "other-member")] {
        let mut source = source();
        let mut point = point();
        if change == "other-member" {
            let SourcePartition::InstanceLocal { member: Some(member), .. } = &mut source.partition else { panic!() };
            member.native.id = "another-member".into();
        }
        let SourceObservation::Snapshot {
            header: None,
            scope: Some(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::TableMemoryScope { target, .. })),
            ..
        } = &mut source.observation
        else {
            panic!()
        };
        if change == "new-object" {
            target.object_id += 1;
        }
        if change == "recreated-object" {
            target.created_without_offset = "2020-01-01T00:00:00.0000000".into();
        }
        point.table = target.as_ref().clone();
        RecordedOperationalRead::append(&mut originals, Box::new(captured(source, point, id))).unwrap();
    }
    assert_eq!(originals.len(), 5);
    let mut different = point();
    different.used_table_kibibytes = Some("1".into());
    let contradiction = captured(source(), different, "a");
    assert_eq!(
        RecordedOperationalRead::append(&mut originals, Box::new(contradiction)).unwrap_err().detail,
        Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Conflict))
    );
    assert_eq!(originals.len(), 5);
    let mut full = vec![
        RecordedOperationalRead::Unavailable {
            reason: culprit_model::message!("view.table_memory.sharing_withheld")
        };
        MAX_RECORDED_OPERATIONAL_READS
    ];
    let before = full.clone();
    assert_eq!(
        CollectionStop::from_error(&RecordedOperationalRead::append(&mut full, Box::new(first)).unwrap_err()),
        CollectionStop::RowLimit
    );
    assert_eq!(full, before);
}
#[test]
fn sharing_withdraws_each_original_indivisibly_and_is_idempotent_without_source_owner_or_native_quantities() {
    let roster = culprit_portable_roster::builtin_roster();
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    crate::facts::mssql::TABLE_MEMORY.replace_for_test(
        &mut snapshot,
        vec![
            RecordedOperationalRead::Captured { read: Box::new(captured(source(), point(), "a")) },
            RecordedOperationalRead::Captured { read: Box::new(captured(source(), point(), "c")) },
        ],
    );
    let before = serde_json::to_value(crate::facts::mssql::TABLE_MEMORY.copies(&snapshot)).unwrap();
    let shared = crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &snapshot)).unwrap();
    assert_eq!(crate::facts::mssql::TABLE_MEMORY.iter(&shared).count(), 2);
    assert!(
        crate::facts::mssql::TABLE_MEMORY
            .copies(&shared)
            .iter()
            .all(|original| matches!(original, RecordedOperationalRead::Unavailable { .. }))
    );
    let text = serde_json::to_string(&crate::facts::mssql::TABLE_MEMORY.copies(&shared)).unwrap();
    for private in
        ["9007199254740993", "original-process-and-database", "member", "created_without_offset", "manifest_sha256"]
    {
        assert!(!text.contains(private), "{private}");
    }
    assert_eq!(
        crate::facts::mssql::TABLE_MEMORY
            .copies(&crate::redact::redact_snapshot_in(&crate::test_support::snapshot(&roster, &shared)).unwrap()),
        crate::facts::mssql::TABLE_MEMORY.copies(&shared)
    );
    assert_eq!(serde_json::to_value(crate::facts::mssql::TABLE_MEMORY.copies(&snapshot)).unwrap(), before);
}

#[test]
fn a_partial_source_with_no_records_does_not_authorize_a_memory_point() {
    let point = point();
    let mut source = source();
    assert!(table_memory_point_fits_source(&point, &source));
    let SourceObservation::Snapshot { snapshot, .. } = &mut source.observation else { panic!() };
    snapshot.records = 0;
    snapshot.sources = vec![StateSourceCoverage::observed(MSSQL_TABLE_MEMORY_SOURCE.into(), 0, false)];
    assert!(source.partition_is_consistent());
    assert!(!table_memory_point_fits_source(&point, &source));
}
