use super::*;
use crate::capture_fixtures::memory_clerks::MemoryClerkCase;
use crate::capture_fixtures::memory_clerks::memory_clerk_evidence;
use culprit_model::{
    SectionCell, SectionStatus,
    coverage::StateSourceCoverage,
    error::{ErrorDetail, Result},
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
    limits::OperationGuard,
};
use culprit_protocol::{CollectionStatus, OutboxCaptureState, SourceShutdown};

async fn clerks(reader: &OutboxCaptureReader, id: &str) -> Result<LocalSnapshotAnalysis> {
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: id,
            analysis: LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                    culprit_mssql_portable::capture::LabelledSection::MemoryClerks,
                ),
            ),
            operation: guard.handle(),
        })
        .await?;
    assert_eq!(
        result.kind(),
        LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
            culprit_mssql_portable::capture::LabelledSection::MemoryClerks
        ))
    );
    let LocalCapturedAnalysis::Snapshot(result) = result else { panic!("requested clerk analysis") };
    Ok(result)
}

fn reader(fixture: &LocalCaptureFixture) -> OutboxCaptureReader {
    OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap()
}

#[tokio::test]
async fn shared_originals_reach_the_same_view_with_exact_counts_positions_and_independent_clocks() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let expected_context = source.snapshot_read_context().unwrap();
    let fixture = LocalCaptureFixture::snapshot(source.clone(), rows).await;
    let result = clerks(&reader(&fixture), &fixture.manifest.capture.observation_id).await.unwrap();
    assert_eq!(result.original().connection(), "local-evidence");
    assert_eq!(result.original().bytes_read(), fixture.original_bytes());
    assert_eq!(result.original().collected_from(), fixture.manifest.started_at);
    assert_eq!(Some(result.original().collected_until()), fixture.manifest.finished_at.as_deref());
    let raw = result.original().read();
    assert!(raw.is_valid());
    assert_eq!(raw.description, source);
    assert_eq!(raw.context().unwrap(), expected_context);
    assert!(raw.context().unwrap().database_writable.is_none(), "the read must not invent a role");
    assert_eq!(raw.observations.len(), 3, "the independent source is retained, not filtered from the original body");
    assert_eq!(raw.origin.positions.iter().map(|position| position.row_ordinal).collect::<Vec<_>>(), [0, 1, 2]);
    assert_eq!(raw.origin.capture.capture, fixture.manifest.capture);
    assert_eq!(raw.captured_references().unwrap().len(), 3);
    let report = section(&result);
    assert_eq!(report.value("source_rows").unwrap().shown(), "2");
    assert_eq!(report.header.observed_rows, Some(2));
    assert_eq!(report.header.status, SectionStatus::Collected);
    assert_eq!(
        serde_json::to_value(report).unwrap(),
        serde_json::to_value(
            culprit_core::analysis::labelled::explain_captured(
                culprit_mssql_portable::capture::LabelledSection::MemoryClerks,
                raw
            )
            .unwrap()
        )
        .unwrap()
    );
    assert_eq!(report.value("observed_from").unwrap().shown(), expected_context.observed_from);
    assert_eq!(report.header.provenance, expected_context.section_origin().unwrap());
    assert!(!report.body.entries.is_empty());
    for entry in &report.body.entries {
        assert_eq!(entry.value("pages_kb").unwrap().shown(), "9007199254740993");
        assert_eq!(entry.value("shared_memory_committed_kb").unwrap().shown(), "0");
        assert_eq!(entry.value("shared_memory_reserved_kb"), Some(&SectionCell::Missing));
    }
    let retained = result.into_read();
    assert_eq!(retained.description, source);
    assert!(retained.is_valid());
}

#[tokio::test]
async fn native_partial_and_denied_sources_do_not_become_healthy_empty_after_a_complete_local_read() {
    for denied in [false, true] {
        let (mut source, mut rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
        let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation
        else {
            panic!()
        };
        if denied {
            rows.retain(
                |row| !matches!(row, TelemetryRecord::Operational(row) if row.source == culprit_mssql::read_sources::resources::MEMORY_CLERKS.id),
            );
            header.records = rows.len() as u32;
            header.sources[0] = StateSourceCoverage::unavailable(
                culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(),
                culprit_model::error::ErrorCode::PermissionDenied,
                None,
            );
        } else {
            header.sources[0] = StateSourceCoverage::observed(
                culprit_mssql::read_sources::resources::MEMORY_CLERKS.id.into(),
                2,
                false,
            );
        }
        let fixture = LocalCaptureFixture::snapshot(source, rows).await;
        let result = clerks(&reader(&fixture), &fixture.manifest.capture.observation_id).await.unwrap();
        assert_eq!(
            section(&result).header.status,
            if denied { SectionStatus::Unavailable } else { SectionStatus::Partial }
        );
        assert_eq!(section(&result).body.entries.len(), if denied { 0 } else { 2 });
        assert_eq!(result.original().read().observations.len(), if denied { 1 } else { 3 });
        assert_eq!(result.original().read().source_coverage("independent-native-counters").unwrap().records, 1);
    }
}

#[tokio::test]
async fn analysis_kind_and_declared_shared_source_cannot_be_inferred_from_a_counter_body() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let fixture = LocalCaptureFixture::snapshot(source, rows).await;
    let error = read(&reader(&fixture), &fixture.manifest.capture.observation_id).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)));

    let case = page_server_read_evidence_cases().remove(0);
    let history = LocalCaptureFixture::query_history(case.source, case.records).await;
    let error = clerks(&reader(&history), &history.manifest.capture.observation_id).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)));

    let (database_source, rows) = memory_clerk_evidence(MemoryClerkCase::Exact);
    let database = LocalCaptureFixture::snapshot(database_source, rows).await;
    assert!(clerks(&reader(&database), &database.manifest.capture.observation_id).await.is_err());

    let (mut source, mut rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let SourceObservation::Snapshot { snapshot: header, header: None, scope: None } = &mut source.observation else {
        panic!()
    };
    header.sources[0].source = "different-native-source".into();
    for row in &mut rows {
        if let TelemetryRecord::Operational(row) = row
            && row.source == culprit_mssql::read_sources::resources::MEMORY_CLERKS.id
        {
            row.source = "different-native-source".into();
        }
    }
    let missing = LocalCaptureFixture::snapshot(source, rows).await;
    assert_eq!(missing.manifest.status, CollectionStatus::Complete);
    assert!(clerks(&reader(&missing), &missing.manifest.capture.observation_id).await.is_err());
}

#[tokio::test]
async fn both_analysis_kinds_share_the_original_filesystem_lock_and_saved_connection_admission() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let mut fixture = LocalCaptureFixture::snapshot(source, rows).await;
    let directory_reader = OutboxCaptureReader::directory(
        fixture.directory.clone(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let error = clerks(&directory_reader, &fixture.manifest.capture.observation_id).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::Locked)));
    drop(fixture.outbox.take());
    assert_eq!(
        section(&clerks(&directory_reader, &fixture.manifest.capture.observation_id).await.unwrap())
            .header
            .observed_rows,
        Some(2)
    );
    let guard = OperationGuard::new(directory_reader.timeout()).unwrap();
    let error = directory_reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("another-connection")),
            connection: "another-connection",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                    culprit_mssql_portable::capture::LabelledSection::MemoryClerks,
                ),
            ),
            operation: guard.handle(),
        })
        .await
        .unwrap_err();
    assert_eq!(error.code, culprit_model::error::ErrorCode::NotFound);
}

#[tokio::test]
async fn one_semaphore_preserves_cancelled_and_expired_operations_without_poisoning_later_reads() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let fixture = LocalCaptureFixture::snapshot(source, rows).await;
    let reader = reader(&fixture);
    let permit = reader.readers.acquire().await.unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let cancelled = guard.handle();
    drop(guard);
    let error = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                    culprit_mssql_portable::capture::LabelledSection::MemoryClerks,
                ),
            ),
            operation: cancelled,
        })
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));
    tokio::time::pause();
    let guard = OperationGuard::new(Duration::from_millis(1)).unwrap();
    let error = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                    culprit_mssql_portable::capture::LabelledSection::MemoryClerks,
                ),
            ),
            operation: guard.handle(),
        })
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut)));
    drop(permit);
    assert!(clerks(&reader, &fixture.manifest.capture.observation_id).await.unwrap().original().read().is_valid());
}

#[tokio::test]
async fn changed_original_bytes_and_insufficient_budgets_cannot_publish_partial_local_results() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let fixture = LocalCaptureFixture::snapshot(source, rows).await;
    for budget in [
        CompletedCaptureBudget { max_rows: 2, ..Default::default() },
        CompletedCaptureBudget { max_bytes: fixture.original_bytes() - 1, ..Default::default() },
    ] {
        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            budget,
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let error = clerks(&reader, &fixture.manifest.capture.observation_id).await.unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
    }
    assert!(clerks(&reader(&fixture), &fixture.manifest.capture.observation_id).await.is_ok());
    let body = fixture.capture_directory.join(&fixture.manifest.files[0].file);
    let original = std::fs::read_to_string(&body).unwrap();
    let changed = original.replace("9007199254740993", "9007199254740994");
    assert_ne!(original, changed);
    assert_eq!(original.len(), changed.len());
    std::fs::write(body, changed).unwrap();
    assert!(clerks(&reader(&fixture), &fixture.manifest.capture.observation_id).await.is_err());
    assert_eq!(
        fixture.outbox.as_ref().unwrap().status(1, None).await.unwrap().entries[0].state,
        OutboxCaptureState::Quarantined
    );
}

#[tokio::test]
async fn an_unconfirmed_source_owner_cannot_supply_a_clerk_result() {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    let fixture = LocalCaptureFixture::with_shutdown(source, rows, SourceShutdown::Unconfirmed).await;
    let error = clerks(&reader(&fixture), &fixture.manifest.capture.observation_id).await.unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::SourceUnconfirmed)));
}
