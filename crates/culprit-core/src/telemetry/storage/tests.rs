use super::{
    CollectionDescription, CollectionTarget, FileKind, ObservationReadContext, SnapshotDataset, SourceObservation,
    StateSourceCoverage, StorageRead,
};
use crate::telemetry::{
    ExportedRecord, PagedSnapshotDescription, SourceCompletion, StateSnapshotDescription, TelemetryRecord,
};
use culprit_model::{CaptureIdentity, NativeIdentity, SharedResourceIdentity, SharedResourceKind, SourceContinuity};
use culprit_mssql::resources::space::SpaceAllocationKind;
use culprit_mssql::resources::space::StoragePopulation;
use culprit_mssql::resources::{
    files::{MssqlDatabaseFile, StorageFileSizeBasis},
    space::SpaceAllocation,
};
use culprit_protocol::SourcePartition;
mod shared_tempdb_log;
fn rows() -> Vec<crate::Observation> {
    let fixture: serde_json::Value =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/storage.native.json")))
            .unwrap();
    let space = serde_json::from_value(fixture["space"].clone()).unwrap();
    let file: MssqlDatabaseFile = serde_json::from_value(fixture["file"].clone()).unwrap();
    vec![
        crate::Observation::sample(
            crate::source_id::FILE_CAPACITY,
            "filegroup:1",
            crate::ObservationBody::OperationalSpace(space),
        ),
        crate::Observation::sample(
            crate::source_id::FILE_CAPACITY,
            file.key().unwrap(),
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                crate::facts::MssqlFact::MssqlDatabaseFile(Box::new(file)),
            )),
        ),
    ]
}
fn read() -> StorageRead {
    StorageRead {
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
        sources: vec![StateSourceCoverage::collected(crate::source_id::FILE_CAPACITY.into(), 2)],
        observations: rows(),
        read_complete: true,
    }
}
fn snapshot_source() -> CollectionDescription {
    let read = read();
    CollectionDescription {
        target: read.target,
        partition: SourcePartition::Target,
        source: "operational-state".into(),
        continuity: SourceContinuity::Unverified,
        observation: SourceObservation::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T12:00:00Z".into(),
            observed_until: "2020-01-01T12:00:01Z".into(),
            records: 2,
            sources: read.sources,
        }),
    }
}
fn paged_source() -> CollectionDescription {
    let mut source = snapshot_source();
    source.observation = SourceObservation::paged(PagedSnapshotDescription {
        dataset: SnapshotDataset::Operational,
        observed_from: "2020-01-01T12:00:00Z".into(),
        sources: vec![crate::source_id::FILE_CAPACITY.into()],
    });
    source
}

#[test]
fn paged_storage_accepts_native_points_after_its_start_but_does_not_claim_closed_coverage() {
    let roster = culprit_portable_roster::builtin_roster();
    let open = paged_source();
    let capture = CaptureIdentity { observation_id: "paged-storage-admission".into(), revision: None };
    let points = rows();
    for point in &points {
        assert!(
            ExportedRecord::new_in(
                &open,
                &capture,
                TelemetryRecord::Operational(point.clone()),
                crate::test_support::engine(&roster, &open.target.engine())
            )
            .is_ok()
        );
    }
    assert!(!open.observation.covers_request());
    assert!(StorageRead::from_source(&open, points.clone(), true).is_err());
    let SourceObservation::Snapshot { snapshot: completion, header: None, scope: None } = snapshot_source().observation
    else {
        panic!()
    };
    let closed = open.completed(SourceCompletion::plain_snapshot(completion)).unwrap().unwrap();
    assert!(StorageRead::from_source(&closed, points, true).unwrap().is_valid());
}

#[test]
fn filegroups_cannot_be_rebranded_as_log_or_temp_capacity_even_with_matching_coverage() {
    for source in [crate::source_id::LOG_CAPACITY, crate::source_id::TEMP_CAPACITY] {
        let mut read = read();
        read.observations[0].source = source.into();
        read.sources = vec![
            StateSourceCoverage::collected(source.into(), 1),
            StateSourceCoverage::collected(crate::source_id::FILE_CAPACITY.into(), 1),
        ];
        assert!(!read.observations[0].is_valid());
        assert!(!read.is_valid());
    }
    let mut point = rows().remove(0);
    point.source = "plugin-filegroup".into();
    assert!(point.is_valid(), "custom sample sources remain valid outside a built-in read");
}

#[test]
fn retained_charts_use_native_filegroup_names_and_do_not_invent_missing_evidence() {
    let mut read = StorageRead::from_source(&snapshot_source(), rows(), true).unwrap();
    let projected = crate::facts::mssql::projected_spaces(&read);
    let [usage] = projected.as_slice() else { panic!("native files do not add a second allocation") };
    assert_eq!(usage.name, culprit_mssql::resources::space::filegroup_name("sample", "PRIMARY"));
    assert_eq!(usage.used_bytes, 0.0);
    let origin = usage.origin.as_ref().unwrap();
    assert_eq!(origin.source, crate::source_id::FILE_CAPACITY);
    assert_eq!(origin.key, "filegroup:1");
    let crate::ObservationBody::OperationalSpace(space) = &mut read.observations[0].body else { panic!() };
    space.native_name = None;
    assert!(read.is_valid());
    assert!(crate::facts::mssql::projected_spaces(&read).is_empty());
    assert!(read.space(origin).is_some());
}

fn tempdb_allocations() -> StorageRead {
    let mut source = snapshot_source();
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { panic!() };
    header.records = 1;
    header.sources = vec![StateSourceCoverage::collected(crate::source_id::TEMP_CAPACITY.into(), 1)];
    let crate::ObservationBody::OperationalSpace(mut space) = rows().remove(0).body else { panic!() };
    space.kind = FileKind::Temp;
    space.scope = culprit_model::resources::FileScope::Server;
    space.population = StoragePopulation::SharedTempdbDataFiles;
    space.database = None;
    space.native_name = None;
    space.growth_enabled = None;
    space.parts = vec![
        SpaceAllocation { kind: SpaceAllocationKind::UserObjects, bytes: Some("0".into()) },
        SpaceAllocation { kind: SpaceAllocationKind::VersionStore, bytes: None },
    ];
    let row = crate::Observation::sample(
        crate::source_id::TEMP_CAPACITY,
        "shared-tempdb",
        crate::ObservationBody::OperationalSpace(space),
    );
    assert_eq!(row.scope, culprit_model::MeasurementScope::Server);
    StorageRead::from_source(&source, vec![row], true).unwrap()
}

#[test]
fn retained_tempdb_charts_keep_allocation_labels_and_zero_but_skip_unmeasured_parts() {
    let read = tempdb_allocations();
    let projected = crate::facts::mssql::projected_spaces(&read);
    let [usage] = projected.as_slice() else { panic!() };
    assert_eq!(usage.name, culprit_mssql::resources::space::tempdb_name());
    let [measured] = usage.parts.as_slice() else { panic!() };
    assert_eq!(measured.name, SpaceAllocationKind::UserObjects.label());
    assert_eq!(measured.bytes, 0.0);
}

#[test]
fn a_native_storage_read_requires_its_owner_even_without_a_database_file() {
    let mut source = snapshot_source();
    let SourceObservation::Snapshot { snapshot: header, .. } = &mut source.observation else { panic!() };
    header.records = 1;
    header.sources = vec![StateSourceCoverage::collected(crate::source_id::FILE_CAPACITY.into(), 1)];
    let row = rows().remove(0);
    let mut read = StorageRead::from_source(&source, vec![row.clone()], true).unwrap();
    assert!(read.is_valid());

    source.target = culprit_model::identity::DatabaseIdentity::server(
        culprit_portable_roster::engine_ids::POSTGRES,
        "sample",
        "fixture.invalid",
        1433,
        None,
    )
    .into();
    assert!(source.partition_is_consistent());
    assert!(StorageRead::from_source(&source, vec![row], true).is_err());
    read.target = source.target;
    let ObservationReadContext::Native { context } = &mut read.context else { panic!() };
    context.target = read.target.clone();
    assert!(read.context.is_valid());
    assert!(!read.is_valid());
}

#[test]
fn a_retained_native_file_stays_bound_to_the_database_that_exposed_it() {
    let source = snapshot_source();
    let original = StorageRead::from_source(&source, rows(), true).unwrap();
    let retained: StorageRead = serde_json::from_slice(&serde_json::to_vec(&original).unwrap()).unwrap();
    assert_eq!(retained, original);
    assert!(retained.is_valid());
    for (engine, database) in [
        (culprit_portable_roster::engine_ids::MSSQL, "other"),
        (culprit_portable_roster::engine_ids::POSTGRES, "sample"),
    ] {
        let mut changed = source.clone();
        changed.target =
            culprit_model::identity::DatabaseIdentity::server(engine, database, "fixture.invalid", 1433, None).into();
        assert!(StorageRead::from_source(&changed, rows(), true).is_err());
    }
}

#[test]
fn storage_rows_must_fit_both_final_bounds_even_when_the_open_source_accepted_them() {
    let roster = culprit_portable_roster::builtin_roster();
    let capture = CaptureIdentity { observation_id: "storage-final-bounds".into(), revision: None };
    for boundary in ["before-start", "after-end", "point"] {
        let mut source = snapshot_source();
        let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        match boundary {
            "before-start" => header.observed_from = "2020-01-01T12:00:00.6Z".into(),
            "after-end" => header.observed_until = "2020-01-01T12:00:00.4Z".into(),
            _ => {
                header.observed_from = "2020-01-01T12:00:00.5Z".into();
                header.observed_until = header.observed_from.clone();
            }
        }
        for point in rows() {
            assert_eq!(
                ExportedRecord::new_in(
                    &source,
                    &capture,
                    TelemetryRecord::Operational(point),
                    crate::test_support::engine(&roster, &source.target.engine())
                )
                .is_ok(),
                boundary == "point",
                "{boundary}"
            );
        }
    }
}

#[test]
fn paged_storage_refuses_points_before_start_foreign_databases_and_wrong_or_invalid_headers() {
    let roster = culprit_portable_roster::builtin_roster();
    let capture = CaptureIdentity { observation_id: "paged-storage-refusal".into(), revision: None };
    for change in ["before-start", "foreign-database", "wrong-dataset", "invalid-start", "undeclared-source"] {
        let mut source = paged_source();
        let SourceObservation::PagedSnapshot { snapshot: header, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        match change {
            "before-start" => header.observed_from = "2020-01-01T12:00:00.6Z".into(),
            "wrong-dataset" => header.dataset = SnapshotDataset::Sequences,
            "invalid-start" => header.observed_from = "2020-01-01T12:00:00.0000000001Z".into(),
            "undeclared-source" => header.sources = vec![crate::source_id::LOG_CAPACITY.into()],
            _ => {
                source.target = culprit_model::identity::DatabaseIdentity::server(
                    culprit_portable_roster::engine_ids::MSSQL,
                    "foreign",
                    "fixture.invalid",
                    1433,
                    None,
                )
                .into();
            }
        }
        for point in rows() {
            assert!(
                ExportedRecord::new_in(
                    &source,
                    &capture,
                    TelemetryRecord::Operational(point),
                    crate::test_support::engine(&roster, &source.target.engine())
                )
                .is_err(),
                "{change}"
            );
        }
    }
}
#[test]
fn exact_storage_serialization_preserves_native_values_and_each_declared_population_without_owner_inference() {
    let read = read();
    assert!(read.is_valid());
    let restored: StorageRead = serde_json::from_slice(&serde_json::to_vec(&read).unwrap()).unwrap();
    assert_eq!(restored, read);
    let crate::ObservationBody::OperationalSpace(space) = &restored.observations[0].body else { panic!() };
    assert_eq!(space.total_bytes.as_deref(), Some("9007199254740993"));
    assert_eq!(space.used_bytes.as_deref(), Some("0"));
    assert!(restored.context.native().is_none());
}
#[test]
fn unknown_values_incomplete_bodies_and_unavailable_sources_are_distinct_from_measured_zero() {
    let mut read = read();
    read.observations.remove(0);
    read.read_complete = false;
    assert!(read.is_valid());
    assert_eq!(read.sources[0].records, 2);
    read.read_complete = true;
    assert!(!read.is_valid());
    read.observations.clear();
    read.sources[0] = StateSourceCoverage::unavailable(
        crate::source_id::FILE_CAPACITY.into(),
        culprit_model::error::ErrorCode::PermissionDenied,
        None,
    );
    assert!(read.is_valid());
}
#[test]
fn duplicate_keys_foreign_namespaces_wrong_populations_negative_or_approximate_quantities_are_refused() {
    for invalid in ["duplicate", "foreign", "population", "negative", "float"] {
        let mut read = read();
        match invalid {
            "duplicate" => {
                read.observations[1] = read.observations[0].clone();
            }
            "foreign" => {
                let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlDatabaseFile(file),
                )) = &mut read.observations[1].body
                else {
                    panic!()
                };
                file.database = "foreign".into();
            }
            change => {
                let crate::ObservationBody::OperationalSpace(space) = &mut read.observations[0].body else { panic!() };
                match change {
                    "population" => space.population = StoragePopulation::SharedTempdbDataFiles,
                    "negative" => space.total_bytes = Some("-1".into()),
                    _ => space.total_bytes = Some("1.5".into()),
                }
            }
        };
        assert!(!read.is_valid(), "{invalid}");
    }
}

#[test]
fn ambiguous_allocation_parts_and_contradictory_native_file_units_are_refused() {
    let mut read = read();
    let crate::ObservationBody::OperationalSpace(space) = &mut read.observations[0].body else { panic!() };
    space.parts = vec![
        SpaceAllocation { kind: SpaceAllocationKind::UserObjects, bytes: Some("0".into()) },
        SpaceAllocation { kind: SpaceAllocationKind::UserObjects, bytes: Some("1".into()) },
    ];
    assert!(!read.is_valid(), "a duplicate dimension cannot become the first representative value");
    read.observations = rows();
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlDatabaseFile(
        file,
    ))) = &mut read.observations[1].body
    else {
        panic!()
    };
    file.page_size_bytes = 4096;
    assert!(!read.is_valid(), "the native shape has a documented fixed page unit");
}

#[test]
fn canonical_export_refuses_contradictory_native_file_meanings_before_any_seal_or_projection() {
    let roster = culprit_portable_roster::builtin_roster();
    let read = read();
    let source = snapshot_source();
    let capture = CaptureIdentity { observation_id: "native-storage-admission".into(), revision: None };
    let original = read.observations[1].clone();
    assert!(
        ExportedRecord::new_in(
            &source,
            &capture,
            TelemetryRecord::Operational(original.clone()),
            crate::test_support::engine(&roster, &source.target.engine())
        )
        .is_ok()
    );
    for change in [
        "filestream_allocation",
        "snapshot_allocation",
        "unknown_snapshot",
        "sparse_only_snapshot",
        "offline_used",
        "wrong_kind",
    ] {
        let mut row = original.clone();
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlDatabaseFile(file),
        )) = &mut row.body
        else {
            panic!()
        };
        match change {
            "filestream_allocation" => {
                file.native_type = "2".into();
                file.kind = culprit_model::FileKind::Other;
                file.used_pages = None;
            }
            "snapshot_allocation" => file.database_is_snapshot = Some(true),
            "unknown_snapshot" => file.database_is_snapshot = None,
            "sparse_only_snapshot" => {
                file.database_is_snapshot = None;
                file.is_sparse = Some(true);
                file.size_basis = StorageFileSizeBasis::SnapshotMaximum;
            }
            "offline_used" => file.native_state = "6".into(),
            _ => file.kind = culprit_model::FileKind::Log,
        }
        assert!(
            ExportedRecord::new_in(
                &source,
                &capture,
                TelemetryRecord::Operational(row),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err(),
            "{change}"
        );
    }
}

#[test]
fn sparse_and_missing_snapshot_flags_remain_independent_and_never_repair_native_size_meanings() {
    let mut row = rows().remove(1);
    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlDatabaseFile(
        file,
    ))) = &mut row.body
    else {
        panic!()
    };
    file.database_is_snapshot = None;
    file.is_sparse = Some(true);
    file.size_basis = StorageFileSizeBasis::Unknown;
    file.used_pages = None;
    assert!(file.is_valid(), "sparse alone supplies no database snapshot identity");
    file.database_is_snapshot = Some(true);
    file.native_state = "6".into();
    file.is_sparse = Some(false);
    file.size_basis = StorageFileSizeBasis::SnapshotMaximum;
    assert!(file.is_valid(), "offline snapshot filegroups need not have sparse files");
    file.database_is_snapshot = Some(false);
    file.native_type = "2".into();
    file.kind = culprit_model::FileKind::Other;
    file.size_basis = StorageFileSizeBasis::ContainerUsed;
    assert!(file.is_valid());
}

#[test]
fn native_database_file_rows_cannot_acquire_foreign_engine_or_shared_target_authority() {
    let roster = culprit_portable_roster::builtin_roster();
    let capture = CaptureIdentity { observation_id: "storage-vendor-owner".into(), revision: None };
    for engine in [
        culprit_portable_roster::engine_ids::POSTGRES,
        culprit_portable_roster::engine_ids::MYSQL,
        culprit_portable_roster::engine_ids::YUGABYTE,
    ] {
        let mut read = read();
        let mut source = snapshot_source();
        read.target =
            culprit_model::identity::DatabaseIdentity::server(engine.clone(), "sample", "fixture.invalid", 1433, None)
                .into();
        source.target = read.target.clone();
        assert!(read.target.is_valid(), "the foreign target is coherent before native-family admission");
        assert!(!read.is_valid(), "{engine:?}");
        assert!(
            ExportedRecord::new_in(
                &source,
                &capture,
                TelemetryRecord::Operational(rows().remove(1)),
                crate::test_support::engine(&roster, &source.target.engine())
            )
            .is_err(),
            "{engine:?}"
        );
    }
    let mut read = read();
    read.target = CollectionTarget::Shared(SharedResourceIdentity {
        engine: culprit_portable_roster::engine_ids::MSSQL,
        kind: SharedResourceKind::Instance,
        namespace: NativeIdentity::new("original-machine"),
        native: NativeIdentity::new("original-instance"),
    });
    assert!(!read.is_valid());
}

#[test]
fn recorded_tempdb_allocation_parts_require_their_original_measurements() {
    use crate::analysis::storage::AllocationEvidence;
    let mut snapshot: crate::SnapshotDraft =
        serde_json::from_str(include_str!(concat!(env!("CARGO_MANIFEST_DIR"), "/../../fixtures/mssql-demo.json")))
            .unwrap();
    let read = tempdb_allocations();
    snapshot.set_spaces(crate::facts::mssql::projected_spaces(&read));
    crate::facts::mssql::set_storage_read(&mut snapshot, Some(Box::new(read)));
    let mut projected = snapshot.spaces().next().unwrap().clone();
    assert_eq!(projected.parts.len(), 1);
    // Display labels depend on language and disclosure. Authority belongs to the measured values.
    projected.parts[0].name = "masked".into();
    snapshot.set_spaces(vec![projected.clone()]);
    assert!(AllocationEvidence::from_snapshot(&snapshot).is_ok());

    projected.parts[0].bytes = 1.0;
    snapshot.set_spaces(vec![projected.clone()]);
    assert!(AllocationEvidence::from_snapshot(&snapshot).is_err());
    projected.parts[0].bytes = 0.0;
    projected.parts.push(projected.parts[0].clone());
    snapshot.set_spaces(vec![projected.clone()]);
    assert!(AllocationEvidence::from_snapshot(&snapshot).is_err());
    projected.parts.clear();
    snapshot.set_spaces(vec![projected]);
    assert!(AllocationEvidence::from_snapshot(&snapshot).is_err());
}
