use super::*;
use culprit_model::{
    error::{ErrorDetail, Result},
    error_detail::DeliveryProblem,
    limits::OperationGuard,
};
use culprit_protocol::{CollectionStatus, SourcePartition};
mod change_feed;
use crate::capture_fixtures::{
    change_feed::{ChangeFeedCase, change_feed_evidence},
    database_properties::{DatabasePropertiesCase, database_properties_evidence},
    own_reports,
    performance_counters::{
        PerformanceCounterCase,
        database::{DatabasePerformanceCounterCase, database_performance_counter_evidence},
        performance_counter_evidence,
    },
    storage::{StorageCase, file_summary::assert_storage_file_summary, storage_evidence},
};
use culprit_model::coverage::SourceState;
use culprit_native_collector::collector::analytical::test_support::local_snapshot_evidence_cases;

type Original = (CollectionDescription, Vec<TelemetryRecord>);

pub(super) fn originals(kind: LocalCaptureAnalysisKind) -> Original {
    recorded(kind).unwrap_or_else(|| panic!("no original for {kind:?}"))
}

fn recorded(kind: LocalCaptureAnalysisKind) -> Option<Original> {
    // Recorded through the selected SQLite provider by the file-catalog integration test.
    let catalog = match kind {
        LocalCaptureAnalysisKind::CatalogObjects => Some(include_str!("snapshots/catalog_objects.json")),
        LocalCaptureAnalysisKind::CatalogMeasurements => Some(include_str!("snapshots/catalog_measurements.json")),
        _ => None,
    };
    if let Some(original) = catalog {
        return Some(serde_json::from_str(original).unwrap());
    }
    let name = serde_json::to_value(kind).unwrap();
    let case = local_snapshot_evidence_cases().into_iter().find(|case| name == case.analysis)?;
    Some((case.source, case.records))
}

fn snapshot_reports() -> Vec<LocalCaptureAnalysisKind> {
    LocalCaptureAnalysisKind::all()
        .filter(|kind| matches!(kind.read_plan(), LocalCaptureReadPlan::Snapshot(_)))
        .collect()
}

async fn analyze_selected(
    reader: &OutboxCaptureReader,
    id: &str,
    kind: LocalCaptureAnalysisKind,
) -> Result<LocalCapturedAnalysis> {
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: id,
            analysis: kind,
            operation: guard.handle(),
        })
        .await?;
    assert_eq!(result.kind(), kind);
    Ok(result)
}
async fn analyze(
    reader: &OutboxCaptureReader,
    id: &str,
    kind: LocalCaptureAnalysisKind,
) -> Result<LocalSnapshotAnalysis> {
    let result = analyze_selected(reader, id, kind).await?;
    let LocalCapturedAnalysis::Snapshot(result) = result else { panic!("one generic Operational result") };
    Ok(result)
}
fn reader(fixture: &LocalCaptureFixture, budget: CompletedCaptureBudget) -> OutboxCaptureReader {
    OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        budget,
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap()
}

/// The tests that go over all reports stop at the first one without an original. This one names all of them.
#[test]
fn every_report_of_a_snapshot_has_an_original_in_the_tests() {
    let missing: Vec<_> = snapshot_reports().into_iter().filter(|kind| recorded(*kind).is_none()).collect();
    assert!(missing.is_empty(), "`local_snapshot_evidence_cases` needs a case for {missing:?}");
}

#[tokio::test]
async fn every_new_snapshot_report_retains_one_exact_original_without_source_work_or_scope_relabeling() {
    let kinds = snapshot_reports();
    assert!(!kinds.is_empty());
    assert!(!kinds.contains(&LocalCaptureAnalysisKind::IncidentHistory));
    for kind in kinds {
        let fixture = super::settlement::fixture(kind).await;
        let source = fixture.manifest.description.as_ref().unwrap();
        let header = source.observation.snapshot().expect("the source read plan requires a snapshot original");
        assert!(kind.accepts_snapshot_dataset(header.dataset), "{kind:?}/{:?}", header.dataset);
        assert_eq!(fixture.manifest.status, CollectionStatus::Complete, "{kind:?}");
        let result = analyze_selected(
            &reader(&fixture, CompletedCaptureBudget::default()),
            &fixture.manifest.capture.observation_id,
            kind,
        )
        .await
        .unwrap();
        assert_eq!(fixture.manifest.source_queries, 0, "offline analysis issued a source read");
        let original = match &result {
            LocalCapturedAnalysis::Catalog(value) => {
                assert_eq!(value.original().capture, fixture.manifest.capture);
                assert_eq!(value.collected_from(), fixture.manifest.started_at);
                assert_eq!(Some(value.collected_until()), fixture.manifest.finished_at.as_deref());
                assert_eq!(value.bytes_read(), fixture.original_bytes());
                assert_eq!(value.section().header.observed_rows, Some(header.records));
                assert_eq!(value.section().header.provenance.engine, source.target.engine());
                continue;
            }
            LocalCapturedAnalysis::Snapshot(value) => value.original(),
            LocalCapturedAnalysis::Settings(value) => {
                let read = value.read();
                assert_eq!(&read.description, source);
                assert_eq!(read.origin.capture.capture, fixture.manifest.capture);
                assert_eq!(value.connection(), "local-evidence");
                assert_eq!(value.bytes_read(), fixture.original_bytes());
                assert!(read.read_complete && read.is_valid());
                assert_eq!(read.origin.positions.len(), read.observations.len());
                assert!(
                    read.captured_references()
                        .unwrap()
                        .iter()
                        .all(|reference| reference.capture_ref() == read.origin.capture)
                );
                continue;
            }
            LocalCapturedAnalysis::WaitCounters(value) => {
                let read = value.read();
                assert!(read.read_complete);
                assert!(culprit_core::telemetry::checked_wait_counters(read, &source.target.engine()).is_some());
                assert!(
                    culprit_core::telemetry::checked_wait_counters(
                        read,
                        &culprit_portable_roster::engine_ids::POSTGRES
                    )
                    .is_none()
                );
                assert_eq!(value.bytes_read(), fixture.original_bytes());
                assert_eq!(value.collected_from(), fixture.manifest.started_at);
                assert_eq!(Some(value.collected_until()), fixture.manifest.finished_at.as_deref());
                assert_eq!(read.sources, header.sources);
                for row in &read.observations {
                    assert_eq!(value.reference(&row.source, &row.wait_type).unwrap().capture, fixture.manifest.capture);
                }
                continue;
            }
            _ => panic!("{kind:?}: the snapshot plan returned a different capture family"),
        };
        let read = original.read();
        assert_eq!(&read.description, fixture.manifest.description.as_ref().unwrap(), "{kind:?}");
        assert_eq!(original.connection(), "local-evidence");
        assert_eq!(original.collected_from(), fixture.manifest.started_at);
        assert_eq!(Some(original.collected_until()), fixture.manifest.finished_at.as_deref());
        assert_eq!(original.bytes_read(), fixture.original_bytes());
        assert!(read.read_complete && read.is_valid());
        assert_eq!(read.origin.capture.capture, fixture.manifest.capture);
        assert_eq!(read.origin.positions.len(), read.observations.len());
        assert_eq!(read.context().unwrap().partition, read.description.partition);
        assert!(
            read.captured_references().unwrap().iter().all(|reference| reference.capture_ref() == read.origin.capture)
        );
        if let LocalCapturedAnalysis::Snapshot(analysis) = &result
            && let LocalSnapshotReport::Engine(culprit_core::EngineReport::Mssql(
                culprit_mssql::own_reports::MssqlReport::QueryCompilation(report),
            )) = analysis.report()
        {
            assert_eq!(
                read.context().unwrap().partition,
                SourcePartition::Target,
                "query-global data namespace is not the compiler execution owner"
            );
            assert!(report.comparison.is_none() && report.definition_read.is_none());
            assert!(!report.entries.is_empty());
        }
    }
}

#[tokio::test]
async fn native_counter_and_database_property_visibility_remain_separate_from_fully_read_local_bodies() {
    for case in PerformanceCounterCase::ALL {
        let (source, rows) = performance_counter_evidence(case);
        let expected = source.observation.snapshot().unwrap().sources[0].clone();
        let fixture = LocalCaptureFixture::snapshot(source, rows).await;
        let result = analyze(
            &reader(&fixture, CompletedCaptureBudget::default()),
            &fixture.manifest.capture.observation_id,
            own_reports::performance_counters::ANALYSIS,
        )
        .await
        .unwrap();
        let LocalSnapshotReport::Engine(report) = result.report() else { panic!() };
        let report = own_reports::performance_counters::only(report);
        assert_eq!(report.native_source.as_ref(), Some(&expected));
        assert_eq!(report.source_state, Some(expected.state));
        assert_eq!(report.read_complete, Some(true));
        assert_eq!(result.original().read().source_coverage("independent-native-counters").unwrap().records, 1);
        assert_eq!(report.observed_observations, expected.records);
        if case == PerformanceCounterCase::Denied {
            assert!(report.entries.is_empty());
        }
        if case == PerformanceCounterCase::Exact {
            assert!(report.entries.iter().any(|entry| entry.raw_value == "9007199254740993"));
            assert_eq!(
                report.native_counter_rows,
                Some(11),
                "actual retained rows, independently of the larger fixed source selection"
            );
        }
    }
    for case in DatabasePropertiesCase::ALL {
        let (source, rows) = database_properties_evidence(case);
        let expected = source.observation.snapshot().unwrap().sources[0].state;
        let fixture = LocalCaptureFixture::snapshot(source, rows).await;
        let result = analyze(
            &reader(&fixture, CompletedCaptureBudget::default()),
            &fixture.manifest.capture.observation_id,
            own_reports::database_properties::ANALYSIS,
        )
        .await
        .unwrap();
        let LocalSnapshotReport::Engine(report) = result.report() else { panic!() };
        let report = own_reports::database_properties::only(report);
        assert_eq!(report.source_state, Some(expected));
        assert_eq!(report.read_complete, Some(true));
        if expected == SourceState::Unavailable {
            assert!(report.fields.is_empty());
        }
    }
}

#[tokio::test]
async fn same_stream_does_not_authorize_a_different_family_or_omit_its_declared_source() {
    let (source, rows) = storage_evidence(StorageCase::Exact);
    let fixture = LocalCaptureFixture::snapshot(source, rows).await;
    let reader = reader(&fixture, CompletedCaptureBudget::default());
    for kind in [
        own_reports::performance_counters::ANALYSIS,
        own_reports::database_properties::ANALYSIS,
        crate::capture_fixtures::own_reports::mssql_configured_log_rates::ANALYSIS,
        LocalCaptureAnalysisKind::Engine(culprit_core::EngineReportKind::Mssql(
            culprit_mssql::own_reports::MssqlReportKind::QueryCompilation,
        )),
    ] {
        assert_eq!(
            analyze(&reader, &fixture.manifest.capture.observation_id, kind).await.unwrap_err().detail,
            Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)),
            "{kind:?}"
        );
    }
    assert!(analyze(&reader, &fixture.manifest.capture.observation_id, own_reports::storage::ANALYSIS).await.is_ok());
}

#[tokio::test]
async fn snapshot_budget_boundaries_refuse_a_missing_original_body_and_allow_the_exact_verified_bytes() {
    let (source, rows) = performance_counter_evidence(PerformanceCounterCase::Exact);
    let fixture = LocalCaptureFixture::snapshot(source, rows).await;
    for budget in [
        CompletedCaptureBudget { max_rows: 1, ..Default::default() },
        CompletedCaptureBudget { max_bytes: fixture.original_bytes() - 1, ..Default::default() },
    ] {
        let error = analyze(
            &reader(&fixture, budget),
            &fixture.manifest.capture.observation_id,
            own_reports::performance_counters::ANALYSIS,
        )
        .await
        .unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    }
    let result = analyze(
        &reader(&fixture, CompletedCaptureBudget { max_bytes: fixture.original_bytes(), ..Default::default() }),
        &fixture.manifest.capture.observation_id,
        own_reports::performance_counters::ANALYSIS,
    )
    .await
    .unwrap();
    assert_eq!(result.original().bytes_read(), fixture.original_bytes());
}

#[tokio::test]
async fn cold_snapshot_reads_preserve_original_proofs_and_reject_tampered_native_values() {
    let (source, rows) = performance_counter_evidence(PerformanceCounterCase::Exact);
    let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
    let before = analyze(
        &reader(&fixture, CompletedCaptureBudget::default()),
        &fixture.manifest.capture.observation_id,
        own_reports::performance_counters::ANALYSIS,
    )
    .await
    .unwrap();
    let bytes = serde_json::to_vec(before.original().read()).unwrap();
    drop(fixture.outbox.take());
    let reader = OutboxCaptureReader::directory(
        fixture.directory.clone(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let restored =
        analyze(&reader, &fixture.manifest.capture.observation_id, own_reports::performance_counters::ANALYSIS)
            .await
            .unwrap();
    assert_eq!(serde_json::to_vec(restored.original().read()).unwrap(), bytes);
    let path = fixture.capture_directory.join(&fixture.manifest.files[0].file);
    let original = std::fs::read_to_string(&path).unwrap();
    let changed = original.replace("9007199254740993", "9007199254740994");
    assert_ne!(changed, original);
    std::fs::write(path, changed).unwrap();
    assert!(
        analyze(&reader, &fixture.manifest.capture.observation_id, own_reports::performance_counters::ANALYSIS)
            .await
            .is_err()
    );
}

#[tokio::test]
async fn selected_database_counters_reuse_one_original_local_reader_and_keep_the_existing_analysis_kind() {
    for case in DatabasePerformanceCounterCase::ALL {
        let (source, rows) = database_performance_counter_evidence(case);
        let fixture = LocalCaptureFixture::snapshot(source.clone(), rows.clone()).await;
        let reader = reader(&fixture, CompletedCaptureBudget::default());
        let result =
            analyze(&reader, &fixture.manifest.capture.observation_id, own_reports::performance_counters::ANALYSIS)
                .await
                .unwrap();
        let LocalSnapshotReport::Engine(report) = result.report() else { panic!() };
        let report = own_reports::performance_counters::only(report);
        assert_eq!(&result.original().read().description, &source);
        assert_eq!(result.original().read().observations.len(), rows.len());
        assert_eq!(report.database.as_deref(), Some("shop"));
        assert_eq!(report.native_database_id.as_deref(), Some("7"));
        assert_eq!(report.source_state, Some(source.observation.snapshot().unwrap().sources[0].state));
        assert_eq!(result.original().bytes_read(), fixture.original_bytes());
        assert!(result.original().read().is_valid());
        assert_eq!(fixture.manifest.source_queries, 0);
        for other in [
            own_reports::storage::ANALYSIS,
            own_reports::database_properties::ANALYSIS,
            LocalCaptureAnalysisKind::Engine(culprit_core::EngineReportKind::Mssql(
                culprit_mssql::own_reports::MssqlReportKind::QueryCompilation,
            )),
        ] {
            assert_eq!(
                analyze(&reader, &fixture.manifest.capture.observation_id, other).await.unwrap_err().detail,
                Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)),
                "{other:?}"
            );
        }
    }
}

#[tokio::test]
async fn local_storage_file_summary_reuses_one_original_and_keeps_independent_log_failure_and_unknown_quantities() {
    for case in [
        StorageCase::FileCensus,
        StorageCase::FileCensusUnknownUsage,
        StorageCase::FileCensusUnknownBasis,
        StorageCase::FileCensusPartial,
        StorageCase::FileCensusDenied,
        StorageCase::FileCensusLogDenied,
        StorageCase::FileCensusLarge,
    ] {
        let (source, rows) = storage_evidence(case);
        let fixture = LocalCaptureFixture::snapshot(source.clone(), rows).await;
        let bytes = fixture.original_bytes();
        let result = analyze(
            &reader(&fixture, CompletedCaptureBudget { max_bytes: bytes, ..Default::default() }),
            &fixture.manifest.capture.observation_id,
            own_reports::storage::ANALYSIS,
        )
        .await
        .unwrap();
        let LocalSnapshotReport::Engine(report) = result.report() else { unreachable!() };
        assert_storage_file_summary(own_reports::storage::only(report), case);
        assert_eq!(result.original().bytes_read(), bytes);
        assert_eq!(result.original().read().description, source);
        assert_eq!(fixture.manifest.source_queries, 0);
    }
}
