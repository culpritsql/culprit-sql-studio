use super::*;
use crate::capture_fixtures::group_replication::GroupReplicationCase;
use crate::capture_fixtures::group_replication::{group_replication_evidence, group_replication_report};
use culprit_core::{EngineReport, EngineReportKind};
use culprit_model::{error::Result, limits::OperationGuard};
use culprit_mysql_knowledge::own_reports::{MysqlReport, MysqlReportKind};

const KIND: LocalCaptureAnalysisKind =
    LocalCaptureAnalysisKind::Engine(EngineReportKind::Mysql(MysqlReportKind::GroupReplication));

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
    for case in GroupReplicationCase::ALL {
        let (source, records) = group_replication_evidence(case);
        let expected = serde_json::to_value(group_replication_report(&source, &records)).unwrap();
        let fixture = LocalCaptureFixture::snapshot(source, records).await;
        let outbox = fixture.outbox.as_ref().unwrap();
        let reader = OutboxCaptureReader::delivery(
            outbox.delivery(),
            CompletedCaptureBudget::default(),
            std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
        )
        .unwrap();
        let analysis =
            analyze(&reader, "local-evidence", &fixture.manifest.capture.observation_id, KIND).await.unwrap();
        let LocalSnapshotReport::Engine(EngineReport::Mysql(MysqlReport::GroupReplication(reports))) =
            analysis.report()
        else {
            panic!("another report")
        };
        let [report] = reports.as_slice() else { panic!("one capture is one report") };
        assert_eq!(serde_json::to_value(report).unwrap(), expected);
        assert_eq!(
            analysis.original().read().description.target,
            fixture.manifest.description.as_ref().unwrap().target
        );
        assert_eq!(report.sources.len(), 2);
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
    let (source, records) = group_replication_evidence(GroupReplicationCase::Queued);
    let fixture = LocalCaptureFixture::snapshot(source, records).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let id = &fixture.manifest.capture.observation_id;
    assert!(analyze(&reader, "another-saved-connection", id, KIND).await.is_err());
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
    assert!(analyze(&reader, "local-evidence", id, KIND).await.is_ok());
}
