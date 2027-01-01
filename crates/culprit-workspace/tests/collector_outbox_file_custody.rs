//! Native header and record custody through the domain-parameterized file writer.
use culprit_admission::durable_fs;
use culprit_core::telemetry::{BuiltinCaptureFiles, DiagnosticInvestigationLineage, ObservationReferences};
use culprit_model::{Result, t};
use culprit_native_collector::collector::capture::{CaptureAdmission, test_capture_admission};
use culprit_native_collector::collector::capture_files::CaptureFiles;
use std::path::Path;

type Writer = CaptureFiles<BuiltinCaptureFiles, ObservationReferences>;

fn create(
    directory: &Path,
    request: CollectionRequest,
    capture: CaptureIdentity,
    investigation: Option<DiagnosticInvestigationLineage>,
) -> Result<Writer> {
    create_bound(test_capture_admission(), directory, request, capture, investigation, None)
}

fn create_bound(
    admission: Arc<dyn CaptureAdmission<BuiltinCaptureFiles>>,
    directory: &Path,
    request: CollectionRequest,
    capture: CaptureIdentity,
    investigation: Option<DiagnosticInvestigationLineage>,
    binding: Option<culprit_native_collector::collector::capture_files::SavedBindingSeal>,
) -> Result<Writer> {
    Writer::create_in(admission, directory, request, capture, investigation, binding)
}

use culprit_core::telemetry::{CollectionDescription, CollectionRequest};
use culprit_model::{CaptureIdentity, error_detail::CollectionStop, locate_error};
use culprit_portable_roster::engine_ids;
use culprit_protocol::CollectionBudget;
use culprit_protocol::CollectionStatus;
use std::{fs, sync::Arc};

fn request() -> CollectionRequest {
    CollectionRequest {
        subject: culprit_protocol::CollectionSubject::Database,
        selection: culprit_core::telemetry::CollectionSelection::QueryHistory {
            from: "2020-01-01T06:00:00Z".into(),
            until: "2020-01-01T07:00:00Z".into(),
        },
        budget: CollectionBudget::default(),
    }
}

#[test]
fn a_valid_header_cannot_fall_back_to_a_builtin_outside_the_supplied_roster() {
    use culprit_core::telemetry::*;
    use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
    use culprit_protocol::CollectionSubject;

    let (source, _) = crate::common::runtime_distributions::runtime_distribution_evidence_cases().remove(2);
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mysql(
            MysqlDataset::RuntimeDistributions,
        ))),
        budget: CollectionBudget::default(),
    };
    source.matches_request(&request).unwrap();
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("capture");
    let capture = CaptureIdentity { observation_id: "excluded-runtime-fixture".into(), revision: None };
    let roster = culprit_model::Roster::new([], &[]).unwrap();
    let mut files = create_bound(Arc::new(roster), &directory, request, capture, None, None).unwrap();
    let manifest = fs::read(directory.join("manifest.json")).unwrap();
    let error = files.describe(source).unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
    assert_eq!(fs::read(directory.join("manifest.json")).unwrap(), manifest);
    assert!(files.test_admitted_owner().is_none());
}

#[test]
fn empty_capture_headers_cannot_publish_a_foreign_dataset() {
    use culprit_core::telemetry::*;
    use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
    use culprit_protocol::{CollectionSubject, CollectionTarget};

    let (owned, rows) = crate::common::runtime_distributions::runtime_distribution_evidence_cases().remove(2);
    assert!(rows.is_empty());
    let mut foreign = owned.clone();
    let CollectionTarget::Database(database) = &mut foreign.target else { unreachable!() };
    database.engine = engine_ids::POSTGRES;
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mysql(
            MysqlDataset::RuntimeDistributions,
        ))),
        budget: CollectionBudget::default(),
    };
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("capture");
    let capture = CaptureIdentity { observation_id: "empty-runtime-fixture".into(), revision: None };
    let mut files = create(&directory, request, capture, None).unwrap();
    let manifest_path = directory.join("manifest.json");
    let original_manifest = fs::read(&manifest_path).unwrap();
    let error = files.describe(foreign).expect_err("an empty capture still has an owner-bearing header");
    assert_eq!(error.code, culprit_model::ErrorCode::QueryFailed);
    assert_eq!(error.detail, Some(culprit_model::ErrorDetail::CollectionStopped(CollectionStop::InvalidPage)));
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("capture.description.owner_matches_target"));
    assert_eq!(fs::read(manifest_path).unwrap(), original_manifest);
    assert!(files.manifest.description.is_none());

    files.describe(owned).unwrap();
    files.write_stream(0, &rows).unwrap();
    files.confirm_source(SourceCompletion::Verified).unwrap();
    assert_eq!(files.finish_diagnosed(0).unwrap().manifest.status, CollectionStatus::Complete);
}

#[test]
fn foreign_rows_are_refused_during_append_and_record_reopen() {
    use crate::capture_fixtures::statement_work::node_statement_work_evidence_cases;
    use crate::common::runtime_distributions::runtime_distribution_evidence_cases;
    use culprit_core::telemetry::*;
    use culprit_model::plan::digest;
    use culprit_mysql_knowledge::capture_dataset::MysqlCaptureDataset as MysqlDataset;
    use culprit_protocol::{CollectionSubject, DiagnosticEvidenceRef};

    let (source, rows) = runtime_distribution_evidence_cases().remove(0);
    let (_, mut other) = node_statement_work_evidence_cases().remove(0);
    let foreign = other.remove(0);
    assert_eq!(foreign.stream(), rows[0].stream());
    let request = CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Native(NativeDataset::Mysql(
            MysqlDataset::RuntimeDistributions,
        ))),
        budget: CollectionBudget::default(),
    };
    let root = tempfile::tempdir().unwrap();
    let directory = root.path().join("capture");
    let capture = CaptureIdentity { observation_id: "mixed-row-fixture".into(), revision: None };
    let mut files = create(&directory, request, capture, None).unwrap();
    files.describe(source.clone()).unwrap();

    let stop = files.write_page(0, std::slice::from_ref(&foreign)).unwrap().unwrap();
    assert_eq!(stop.reason, CollectionStop::InvalidPage);
    let rule = Some("telemetry.export.owner_matches_capture");
    assert_eq!(stop.diagnostic().unwrap().locator_in_test(), rule);
    assert_eq!(files.manifest.files[0].rows, 0);

    files.write_stream(0, &rows).unwrap();
    files.verify_source_records().unwrap();
    let path = directory.join(&files.manifest.files[0].file);
    let original = fs::read_to_string(&path).unwrap();
    let mut first: ExportedRecord = serde_json::from_str(original.lines().next().unwrap()).unwrap();
    first.record = foreign;
    let error = DiagnosticEvidenceRef::from_export(&source, &digest(b"fixture-manifest"), &first, 0).unwrap_err();
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), rule);
    let mut replacement = serde_json::to_string(&first).unwrap();
    replacement.push_str(&original[original.find('\n').unwrap()..]);
    fs::write(&path, replacement.as_bytes()).unwrap();
    files.manifest.files[0].bytes = u32::try_from(replacement.len()).unwrap();
    files.manifest.files[0].sha256 = Some(digest(replacement.as_bytes()).into());
    let error = files.verify_source_records().unwrap_err();
    assert_eq!(error.diagnostic().unwrap().locator_in_test(), rule);
}

#[test]
fn the_first_incomplete_stream_supplies_the_capture_rule_even_when_reasons_match() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("capture");
    let capture = CaptureIdentity { observation_id: "fixture".into(), revision: None };
    let mut files = create(&path, request(), capture, None).unwrap();
    let first = locate_error!(CollectionStop::InvalidPage.error(), "capture.test.first_stream");
    let later = locate_error!(CollectionStop::InvalidPage.error(), "capture.test.later_stream");
    for (index, error) in [first, later].iter().enumerate() {
        files.stop(index, CollectionStop::InvalidPage, error.diagnostic());
    }
    let result = files.finish_diagnosed(0).unwrap();
    assert_eq!(result.manifest.status, CollectionStatus::Incomplete(CollectionStop::InvalidPage));
    assert_eq!(result.diagnostic.unwrap().locator_in_test(), Some("capture.test.first_stream"));
}

#[test]
fn export_creation_keeps_the_io_class_without_exposing_the_path() {
    use culprit_model::error::{FailureClass, IoFailure, StorageCode, local_operation_error_detail};

    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("private-path-canary").join("observation");
    let capture = CaptureIdentity { observation_id: "missing-parent".into(), revision: None };

    let error = create(&directory, request(), capture, None).err().unwrap();

    assert_eq!(error.code, culprit_model::ErrorCode::Internal);
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::StorageFailed);
    assert_eq!(error.message, t!("collection.file_error"));
    assert_eq!(error.hint, None);
    let diagnostic = error.diagnostic().unwrap();
    let cause = fs::create_dir(&directory).unwrap_err();
    assert_eq!(
        diagnostic.class,
        Some(FailureClass::Io { kind: IoFailure::NotFound, code: cause.raw_os_error().map(StorageCode::Os) })
    );
    let local = local_operation_error_detail(&error).unwrap();
    assert!(local.contains(&cause.to_string()));
    assert!(local.contains(directory.to_str().unwrap()));
    let owner = "culprit_collector::collection_files";
    let line = diagnostic.locator_in_test().unwrap().strip_prefix(owner).unwrap().strip_prefix(':').unwrap();
    assert!(line.parse::<u32>().unwrap() > 0);
}

#[test]
fn final_header_verification_rejects_clock_member_source_byte_hash_and_count_tampering() {
    use culprit_core::telemetry::*;
    use culprit_model::plan::digest;
    use culprit_protocol::CollectionSubject;
    for change in ["clock", "member", "source", "bytes", "hash", "count"] {
        let temporary = tempfile::tempdir().unwrap();
        let directory = temporary.path().join("observation");
        let (completed, records) =
            crate::capture_fixtures::statement_work::node_statement_work_evidence_cases().remove(0);
        let snapshot = completed.observation.snapshot().unwrap().clone();
        let mut provisional = completed.clone();
        provisional.observation = SourceObservation::paged(PagedSnapshotDescription {
            dataset: snapshot.dataset,
            observed_from: snapshot.observed_from.clone(),
            sources: snapshot.sources.iter().map(|scope| scope.source.clone()).collect(),
        });
        let request = CollectionRequest {
            subject: CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::StatementCounters),
            budget: CollectionBudget::default(),
        };
        let capture = CaptureIdentity { observation_id: "closed-row-proof".into(), revision: None };
        let mut files = create(&directory, request, capture.clone(), None).unwrap();
        files.describe(provisional).unwrap();
        files.begin_page(0).unwrap();
        assert!(files.write_page(0, &records).unwrap().is_none());
        files.seal(0).unwrap();
        files.confirm_source(SourceCompletion::plain_snapshot(snapshot)).unwrap();
        let path = directory.join(&files.manifest.files[0].file);
        match change {
            "bytes" => files.manifest.files[0].bytes += 1,
            "hash" => files.manifest.files[0].sha256 = Some("0".repeat(64).into()),
            "count" => files.manifest.files[0].rows += 1,
            _ => {
                let text = std::fs::read_to_string(&path).unwrap();
                let mut rows =
                    text.lines().map(|line| serde_json::from_str::<ExportedRecord>(line).unwrap()).collect::<Vec<_>>();
                let TelemetryRecord::Operational(row) = &mut rows[0].record else { panic!() };
                let culprit_core::ObservationBody::StatementCounters(point) = &mut row.body else { panic!() };
                match change {
                    "clock" => point.observed_at = culprit_model::UtcInstant::parse("2020-01-01T12:00:02Z").unwrap(),
                    "member" => {
                        point.member =
                            culprit_yugabyte_knowledge::statements::node_member("11111111111111111111111111111111")
                    }
                    "source" => row.source.0.push_str("-tampered"),
                    _ => unreachable!(),
                }
                assert!(rows[0].record.is_valid());
                assert!(ExportedRecord::new(&completed, &capture, rows[0].record.clone()).is_err(), "{change}");
                let mut bytes = Vec::new();
                for row in rows {
                    serde_json::to_writer(&mut bytes, &row).unwrap();
                    bytes.push(b'\n');
                }
                std::fs::write(&path, &bytes).unwrap();
                // Isolate semantic final-header validation: matching file bytes/hash cannot authorize
                // a point outside its native clock/member/source, even after its initial staging succeeded.
                files.manifest.files[0].bytes = bytes.len().try_into().unwrap();
                files.manifest.files[0].sha256 = Some(digest(&bytes).into());
            }
        }
        let manifest = files.finish(3).unwrap();
        assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::InvalidPage), "{change}");
        assert!(!manifest.references.integrity_complete, "{change}");
        assert!(path.is_file(), "failed final proof preserves original retained artifacts");
    }
}
#[test]
fn paged_snapshots_stream_before_counts_exist_and_commit_only_with_matching_final_coverage() {
    use culprit_core::telemetry::*;
    use culprit_model::{
        coverage::StateSourceCoverage,
        native_counters::{CounterUnit, NativeCounterSample},
        time::SourceContinuity,
    };
    for (reported, limit) in [(1, 2), (2, 2), (2, 1)] {
        let temporary = tempfile::TempDir::new().unwrap();
        let request = CollectionRequest {
            subject: culprit_protocol::CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
            budget: CollectionBudget { max_snapshot_rows: limit, ..Default::default() },
        };
        let mut files = create(
            &temporary.path().join("observation"),
            request,
            CaptureIdentity { observation_id: durable_fs::random_id().unwrap(), revision: None },
            None,
        )
        .unwrap();
        files
            .describe(CollectionDescription {
                partition: culprit_protocol::SourcePartition::Target,
                target: culprit_model::DatabaseIdentity::server(
                    engine_ids::MSSQL,
                    "sample",
                    "fixture.invalid",
                    1433,
                    None,
                )
                .into(),
                source: "paged-fixture".into(),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::paged(PagedSnapshotDescription {
                    dataset: SnapshotDataset::Operational,
                    observed_from: "2020-01-01T00:00:00Z".into(),
                    sources: vec!["fixture".into()],
                }),
            })
            .unwrap();
        let record = |key: &str| {
            TelemetryRecord::Operational(culprit_core::Observation::sample(
                "fixture",
                key,
                culprit_core::ObservationBody::CounterSample(NativeCounterSample::gauge(
                    key,
                    7,
                    CounterUnit::Count,
                    culprit_model::MeasurementScope::Database,
                    "native",
                    "count",
                )),
            ))
        };
        files.begin_page(0).unwrap();
        assert!(files.write_page(0, &[record("one")]).unwrap().is_none());
        if limit == 1 {
            files.begin_page(0).unwrap();
            assert_eq!(files.write_page(0, &[record("two")]).unwrap().unwrap().reason, CollectionStop::RowLimit);
        }
        assert_eq!(files.manifest.files[0].rows, 1);
        files.seal(0).unwrap();
        assert!(!files.test_source_rechecked());
        let completion = SourceCompletion::plain_snapshot(StateSnapshotDescription {
            dataset: SnapshotDataset::Operational,
            observed_from: "2020-01-01T00:00:00Z".into(),
            observed_until: "2020-01-01T00:00:01Z".into(),
            records: reported,
            sources: vec![StateSourceCoverage::collected("fixture".into(), reported)],
        });
        if reported == 1 {
            files.confirm_source(completion).unwrap();
            let manifest = files.finish(0).unwrap();
            assert_eq!(manifest.status, CollectionStatus::Complete);
            assert!(manifest.references.complete);
            assert!(matches!(
                manifest.description.unwrap().observation,
                SourceObservation::Snapshot { header: None, scope: None, .. }
            ));
        } else if limit == 2 {
            files.confirm_source(completion).unwrap();
            assert_eq!(files.finish(0).unwrap().status, CollectionStatus::Incomplete(CollectionStop::SourceChanged));
        } else {
            assert!(files.confirm_source(completion).is_err(), "final counts cannot exceed admitted row budget");
            let manifest = files.finish(0).unwrap();
            assert_ne!(manifest.status, CollectionStatus::Complete);
        }
    }
}
#[test]
fn object_definition_stream_counts_and_seals_typed_versions_without_becoming_an_operational_sample() {
    use culprit_core::telemetry::*;
    use culprit_model::{coverage::StateSourceCoverage, time::SourceContinuity};
    use culprit_mssql::catalog::{columns::MssqlColumnDefinition, foreign_keys::MssqlForeignKey};
    use culprit_protocol::TelemetryStream;
    let foreign_key: MssqlForeignKey = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/telemetry-foreign-key.json"
    )))
    .unwrap();
    let column: MssqlColumnDefinition = serde_json::from_str(include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../fixtures/telemetry-column.json"
    )))
    .unwrap();
    for (dataset, source, fact, unavailable) in [
        (
            SnapshotDataset::ForeignKeys,
            "foreign_keys",
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlForeignKey(Box::new(foreign_key)),
            )),
            0,
        ),
        (
            SnapshotDataset::Columns,
            "columns",
            ObjectDefinitionFact::Engine(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::MssqlFact::MssqlColumn(Box::new(column)),
            )),
            1,
        ),
    ] {
        let temporary = tempfile::TempDir::new().unwrap();
        let capture = CaptureIdentity { observation_id: durable_fs::random_id().unwrap(), revision: None };
        let request = CollectionRequest {
            subject: culprit_protocol::CollectionSubject::Database,
            selection: CollectionSelection::plain_snapshot(dataset),
            budget: Default::default(),
        };
        let directory = temporary.path().join("observation");
        let mut files = create(&directory, request, capture, None).unwrap();
        files
            .describe(CollectionDescription {
                partition: culprit_protocol::SourcePartition::Target,
                target: culprit_model::DatabaseIdentity::server(engine_ids::MSSQL, "db", "fixture.invalid", 1433, None)
                    .into(),
                source: format!("{source}-state"),
                continuity: SourceContinuity::Unverified,
                observation: SourceObservation::paged(PagedSnapshotDescription {
                    dataset,
                    observed_from: "2026-11-10T08:00:00Z".into(),
                    sources: vec![source.into()],
                }),
            })
            .unwrap();
        let record = TelemetryRecord::ObjectDefinition(ObjectDefinitionRecord::new(source.into(), fact).unwrap());
        files.begin_page(0).unwrap();
        assert!(files.write_page(0, &[record]).unwrap().is_none());
        files.seal(0).unwrap();
        files
            .confirm_source(SourceCompletion::plain_snapshot(StateSnapshotDescription {
                dataset,
                observed_from: "2026-11-10T08:00:00Z".into(),
                observed_until: "2026-11-10T08:00:01Z".into(),
                records: 1,
                sources: vec![StateSourceCoverage::collected(source.into(), 1)],
            }))
            .unwrap();
        let manifest = files.finish(0).unwrap();
        assert_eq!(manifest.status, CollectionStatus::Complete);
        assert!(manifest.references.complete);
        assert_eq!(manifest.references.unavailable_payloads, unavailable);
        assert_eq!(manifest.files[0].stream, TelemetryStream::ObjectDefinitions);
        assert_eq!(manifest.files[0].rows, 1);
        assert!(directory.join("objects.ndjson").is_file());
        let row: ExportedRecord =
            serde_json::from_str(&std::fs::read_to_string(directory.join("objects.ndjson")).unwrap()).unwrap();
        assert_eq!(row.record.stream(), TelemetryStream::ObjectDefinitions);
        assert!(row.record.is_valid());
    }
}

fn sealed_query_history(directory: &Path) -> Writer {
    let mut files = create(
        directory,
        request(),
        CaptureIdentity { observation_id: durable_fs::random_id().unwrap(), revision: None },
        None,
    )
    .unwrap();
    for index in 0..files.manifest.files.len() {
        files.seal(index).unwrap();
    }
    files
        .describe(CollectionDescription {
            partition: culprit_protocol::SourcePartition::Target,
            target: culprit_model::DatabaseIdentity::server(engine_ids::MSSQL, "sample", "fixture.invalid", 1433, None)
                .into(),
            source: "query-store".into(),
            observation: culprit_core::telemetry::SourceObservation::QueryHistory(
                culprit_protocol::QueryHistoryDescription {
                    recording: culprit_protocol::IntervalRecording::Throughout,
                    query_ids: culprit_protocol::QueryIdGeneration::InTarget,
                    acquisition_owner: None,
                    population_binding: culprit_protocol::QueryHistoryPopulationBinding::Unknown,
                    population_catalog: None,
                    waits: None,
                    interval: culprit_model::TelemetryInterval {
                        native_id: "1".into(),
                        from: request().bounds().unwrap().0.to_rfc3339(),
                        until: request().bounds().unwrap().1.to_rfc3339(),
                    },
                    unlisted: vec![],
                    dimensions: [("replica_group_id".into(), vec!["1".into()])].into(),
                    native_properties: [
                        ("capture_mode".into(), "AUTO".into()),
                        ("waits_capture_enabled".into(), (true).to_string()),
                    ]
                    .into(),
                },
            ),
            continuity: culprit_model::SourceContinuity::Unverified,
        })
        .unwrap();
    files.confirm_source(culprit_core::telemetry::SourceCompletion::Verified).unwrap();
    files
}

#[test]
fn a_preexisting_predictable_sibling_cannot_block_or_receive_a_manifest_commit() {
    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("observation");
    let files = sealed_query_history(&directory);
    let sibling = directory.join(".manifest.json.new");
    fs::write(&sibling, b"unrelated file").unwrap();
    let manifest = files.finish(0).unwrap();
    assert_eq!(manifest.status, CollectionStatus::Complete);
    assert_eq!(fs::read(sibling).unwrap(), b"unrelated file");
}

#[test]
fn failed_final_manifest_commit_leaves_the_previous_manifest_incomplete() {
    use culprit_core::telemetry::SourceObservation;
    use culprit_native_collector::collector::capture_files::MAX_MANIFEST_BYTES;

    let temporary = tempfile::tempdir().unwrap();
    let directory = temporary.path().join("observation");
    let mut files = sealed_query_history(&directory);
    let manifest = directory.join("manifest.json");
    let previous = fs::read(&manifest).unwrap();
    // Bound the final write deterministically without predicting a randomized temporary filename.
    let SourceObservation::QueryHistory(history) = &mut files.manifest.description.as_mut().unwrap().observation else {
        unreachable!()
    };
    history.native_properties.insert("oversized".into(), "x".repeat(MAX_MANIFEST_BYTES));
    let failure = files.finish(0).unwrap_err();
    assert_eq!(CollectionStop::from_error(&failure), CollectionStop::StorageFailed);
    let retained = fs::read(manifest).unwrap();
    assert_eq!(retained, previous);
    let manifest: serde_json::Value = serde_json::from_slice(&retained).unwrap();
    assert_eq!(manifest["status"]["state"], "incomplete");
}

#[test]
fn sealed_files_alone_cannot_promote_source_completeness() {
    let temporary = tempfile::TempDir::new().unwrap();
    let directory = temporary.path().join("observation");
    let mut files = create(
        &directory,
        request(),
        CaptureIdentity { observation_id: durable_fs::random_id().unwrap(), revision: None },
        None,
    )
    .unwrap();
    for index in 0..files.manifest.files.len() {
        files.seal(index).unwrap();
    }
    let manifest = files.finish(0).unwrap();
    assert_eq!(manifest.status, CollectionStatus::Incomplete(CollectionStop::SourceChanged));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&directory).unwrap().permissions().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(directory.join("manifest.json")).unwrap().permissions().mode() & 0o777, 0o600);
    }
}
