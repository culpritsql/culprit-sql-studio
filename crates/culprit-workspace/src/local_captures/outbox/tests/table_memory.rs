use super::*;
use crate::capture_fixtures::table_memory::TableMemoryCase;
use crate::capture_fixtures::table_memory::table_memory_evidence;
use culprit_model::{error::Result, limits::OperationGuard};
use culprit_protocol::TelemetryStream;
async fn analyze(
    reader: &OutboxCaptureReader,
    connection: &str,
    id: &str,
    kind: LocalCaptureAnalysisKind,
) -> Result<LocalSnapshotAnalysis> {
    let operation = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route(connection)),
            connection,
            observation_id: id,
            analysis: kind,
            operation: operation.handle(),
        })
        .await?;
    let LocalCapturedAnalysis::Snapshot(result) = result else { panic!("canonical selected-table analysis") };
    Ok(result)
}
#[tokio::test]
async fn selected_table_original_reopens_all_native_outcomes_without_new_source_work() {
    for case in TableMemoryCase::ALL {
        let (source, records) = table_memory_evidence(case);
        let SourceObservation::Snapshot {
            header: None,
            scope:
                Some(culprit_core::facts::EngineFact::Mssql(culprit_core::facts::MssqlFact::TableMemoryScope {
                    target,
                    ..
                })),
            ..
        } = &source.observation
        else {
            panic!()
        };
        let target = target.clone();
        let fixture = LocalCaptureFixture::snapshot(source.clone(), records).await;
        assert_eq!(
            fixture.manifest.request.selection,
            culprit_core::facts::mssql::table_memory_selection(target.clone())
        );
        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let analysis = analyze(
            &reader,
            "local-evidence",
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::TableMemory),
        )
        .await
        .unwrap();
        let LocalSnapshotReport::Mssql(culprit_core::local_capture_analysis::MssqlSnapshotReport::TableMemory(report)) =
            analysis.report()
        else {
            panic!()
        };
        assert_eq!(report.original.as_ref().unwrap().target, *target);
        assert_eq!(analysis.original().read().description, source);
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            serde_json::to_value(
                culprit_core::telemetry::table_memory_from_capture(analysis.original().read()).unwrap()
            )
            .unwrap()
        );
        assert_eq!(report.source.state, source.observation.snapshot().unwrap().sources[0].state);
        assert_eq!(fixture.manifest.source_queries, 0);
    }
}
#[tokio::test]
async fn wrong_dataset_or_saved_connection_never_relabels_an_original_or_dispatches_a_source() {
    let (source, records) = table_memory_evidence(TableMemoryCase::Exact);
    let fixture = LocalCaptureFixture::snapshot(source, records).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let id = &fixture.manifest.capture.observation_id;
    assert!(
        analyze(
            &reader,
            "different-saved-connection",
            id,
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::TableMemory)
        )
        .await
        .is_err()
    );
    assert!(
        analyze(
            &reader,
            "local-evidence",
            id,
            LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::ColumnstoreRowgroups
            )
        )
        .await
        .is_err()
    );
    assert!(
        analyze(
            &reader,
            "local-evidence",
            id,
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::TableMemory)
        )
        .await
        .is_ok()
    );
    assert_eq!(fixture.manifest.source_queries, 0);
}
#[tokio::test]
async fn missing_sealed_table_memory_body_fails_fresh_verification_without_a_cached_report_fallback() {
    let (source, records) = table_memory_evidence(TableMemoryCase::Exact);
    let fixture = LocalCaptureFixture::snapshot(source, records).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let id = &fixture.manifest.capture.observation_id;
    let original = analyze(
        &reader,
        "local-evidence",
        id,
        LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::TableMemory),
    )
    .await
    .unwrap();
    let file = fixture.manifest.files.iter().find(|file| file.stream == TelemetryStream::OperationalSamples).unwrap();
    std::fs::remove_file(fixture.capture_directory.join(&file.file)).unwrap();
    assert!(
        analyze(
            &reader,
            "local-evidence",
            id,
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::TableMemory)
        )
        .await
        .is_err()
    );
    assert!(original.original().read().is_valid());
}
