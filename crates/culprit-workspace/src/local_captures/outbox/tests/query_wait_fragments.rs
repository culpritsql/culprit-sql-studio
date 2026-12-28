use super::*;
use crate::capture_fixtures::queries::{query_wait_evidence_cases_for, query_wait_fragments_for};
use culprit_model::{error::Result, limits::OperationGuard};
use culprit_mssql::own_reports::{MssqlReport, query_wait_fragments::CapturedQueryWaitFragmentReport};
use culprit_protocol::TelemetryStream;

fn wait_report(result: &LocalOwnQueryHistory) -> &CapturedQueryWaitFragmentReport {
    let culprit_core::EngineReport::Mssql(MssqlReport::QueryWaitFragments(report)) = result.report() else {
        panic!("expected query-wait fragments report")
    };
    report
}

async fn waits(reader: &OutboxCaptureReader, connection: &str, id: &str) -> Result<Box<LocalOwnQueryHistory>> {
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route(connection)),
            connection,
            observation_id: id,
            analysis: QUERY_WAIT_FRAGMENTS,
            operation: guard.handle(),
        })
        .await?;
    let LocalCapturedAnalysis::QueryHistory(result) = result else { panic!("selected native waits") };
    Ok(result)
}
#[tokio::test]
async fn local_wait_history_reuses_one_completed_owner_and_preserves_empty_unknown_disabled_and_fragment_originals() {
    for (source, records) in query_wait_evidence_cases_for(culprit_portable_roster::engine_ids::MSSQL) {
        let fixture = LocalCaptureFixture::query_history(source.clone(), records.clone()).await;
        let reader = OutboxCaptureReader::delivery(
            fixture.outbox.as_ref().unwrap().delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let result = waits(&reader, "local-evidence", &fixture.manifest.capture.observation_id).await.unwrap();
        let report = wait_report(&result);
        assert_eq!(result.history_from(), source.query_history().unwrap().interval.from);
        assert_eq!(result.history_until(), source.query_history().unwrap().interval.until);
        assert_eq!(
            report.entries.len(),
            records.iter().filter(|row| matches!(row, TelemetryRecord::QueryWaits(_))).count()
        );
        assert_eq!(result.bytes_read(), fixture.original_bytes());
        let read = report.read.as_ref().unwrap();
        assert_eq!(read.streams.len(), 1);
        assert_eq!(read.streams[0].stream, TelemetryStream::QueryWaits);
    }
}
#[tokio::test]
async fn local_wait_selection_checks_its_actual_manifest_row_cap_and_refuses_a_foreign_saved_connection() {
    let (source, records) = query_wait_fragments_for(culprit_portable_roster::engine_ids::MSSQL);
    let fixture = LocalCaptureFixture::query_history(source, records).await;
    let id = &fixture.manifest.capture.observation_id;
    let exact = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget { max_rows: 2, ..Default::default() },
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    assert_eq!(wait_report(&waits(&exact, "local-evidence", id).await.unwrap()).entries.len(), 2);
    assert!(waits(&exact, "foreign", id).await.is_err());
    let tight = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget { max_rows: 1, ..Default::default() },
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    assert!(waits(&tight, "local-evidence", id).await.is_err());
    let guard = OperationGuard::new(exact.timeout()).unwrap();
    let operation = guard.handle();
    drop(guard);
    let result = exact
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: id,
            analysis: QUERY_WAIT_FRAGMENTS,
            operation,
        })
        .await;
    assert!(result.is_err());
    assert_eq!(exact.readers.available_permits(), 1);
}
