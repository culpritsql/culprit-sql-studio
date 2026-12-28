use super::*;
use crate::capture_fixtures::queries::query_runtime_fragments_for;
use culprit_model::limits::OperationGuard;
use culprit_mssql::own_reports::MssqlReport;
use culprit_protocol::TelemetryStream;
#[tokio::test]
async fn local_runtime_and_wait_views_select_the_same_original_history_without_losing_unknown_means_or_native_endpoints()
 {
    let (source, records) = query_runtime_fragments_for(culprit_portable_roster::engine_ids::MSSQL, true);
    let fixture = LocalCaptureFixture::query_history(source.clone(), records).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: RUNTIME_FRAGMENTS,
            operation: guard.handle(),
        })
        .await
        .unwrap();
    let LocalCapturedAnalysis::QueryHistory(value) = result else { panic!() };
    let culprit_core::EngineReport::Mssql(MssqlReport::RuntimeFragments(report)) = value.report() else {
        panic!("expected runtime fragments report")
    };
    let read = report.read.as_ref().unwrap();
    assert!(read.is_valid());
    assert_eq!(read.streams[0].stream, TelemetryStream::QueryRuntime);
    assert_eq!(report.entries.len(), 2);
    assert_eq!(value.history_from(), source.query_history().unwrap().interval.from);
    assert_eq!(value.history_until(), source.query_history().unwrap().interval.until);
    assert_eq!(value.bytes_read(), fixture.original_bytes());
    assert_eq!(report.entries[0].executions, "2");
    assert_eq!(
        report.entries[0].metrics[0].statistics[0].text.as_deref(),
        Some(culprit_model::t!("view.runtime_fragments.unknown").as_str())
    );
}
