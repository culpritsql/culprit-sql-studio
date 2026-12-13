use super::*;
use crate::capture_fixtures::galera::GaleraCase;
use crate::capture_fixtures::galera::galera_evidence;
use culprit_model::{error::Result, limits::OperationGuard};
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
async fn original_group_members_and_statistics_are_reanalysed_locally_without_native_credentials_or_provider_work() {
    for case in GaleraCase::ALL {
        let (source, records) = galera_evidence(case);
        let fixture = LocalCaptureFixture::snapshot(source, records).await;
        let outbox = fixture.outbox.as_ref().unwrap();
        let reader = OutboxCaptureReader::delivery(
            outbox.delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let analysis = analyze(
            &reader,
            "local-evidence",
            &fixture.manifest.capture.observation_id,
            LocalCaptureAnalysisKind::Mysql(culprit_core::local_capture_analysis::MysqlCaptureAnalysis::Galera),
        )
        .await
        .unwrap();
        let LocalSnapshotReport::Mysql(culprit_core::local_capture_analysis::MysqlSnapshotReport::Galera(report)) =
            analysis.report()
        else {
            panic!()
        };
        assert_eq!(
            serde_json::to_value(report).unwrap(),
            serde_json::to_value(culprit_core::analysis::galera::explain_captured(analysis.original().read()).unwrap())
                .unwrap()
        );
        assert_eq!(
            analysis.original().read().description.target,
            fixture.manifest.description.as_ref().unwrap().target
        );
        assert_eq!(report.sources.len(), 1);
        use crate::presentation::local_capture::{ENTRY_LIMIT, entry_reference, native_snapshot};
        let public = native_snapshot(&analysis).unwrap();
        assert_eq!(public["entries_available"], report.entries.len());
        let entries = public["entries"].as_array().unwrap();
        assert_eq!(entries.len(), report.entries.len().min(ENTRY_LIMIT));
        for (entry, original) in entries.iter().zip(&report.entries) {
            assert_eq!(entry["reference"], entry_reference(&analysis, &original.reference.observation_key));
            assert_ne!(entry["reference"], original.reference.observation_key);
        }
    }
}
#[tokio::test]
async fn wrong_saved_connection_or_analysis_kind_cannot_attach_a_group_read() {
    let (source, records) = galera_evidence(GaleraCase::Queued);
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
            "another-saved-connection",
            id,
            LocalCaptureAnalysisKind::Mysql(culprit_core::local_capture_analysis::MysqlCaptureAnalysis::Galera)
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
        .is_err()
    );
    assert!(
        analyze(
            &reader,
            "local-evidence",
            id,
            LocalCaptureAnalysisKind::Mysql(culprit_core::local_capture_analysis::MysqlCaptureAnalysis::Galera)
        )
        .await
        .is_ok()
    );
}
