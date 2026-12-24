use super::*;
use crate::capture_fixtures::hyperscale_log_components::hyperscale_log_component_evidence_cases;
use culprit_model::{SectionStatus, coverage::SourceState};
use culprit_model::{error::Result, limits::OperationGuard};
use culprit_protocol::SourceShutdown;

async fn analyze(fixture: &LocalCaptureFixture) -> Result<LocalSnapshotAnalysis> {
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )?;
    let guard = OperationGuard::new(reader.timeout())?;
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(fixture_route("local-evidence")),
            connection: "local-evidence",
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                    culprit_mssql_portable::capture::LabelledSection::HyperscaleLogComponents,
                ),
            ),
            operation: guard.handle(),
        })
        .await?;
    let LocalCapturedAnalysis::Snapshot(result) = result else { panic!("requested component capture") };
    Ok(result)
}
#[tokio::test]
async fn local_component_analysis_reuses_original_counts_native_clocks_and_the_shared_interpreter() {
    for (source, rows) in hyperscale_log_component_evidence_cases() {
        let fixture = LocalCaptureFixture::snapshot(source.clone(), rows).await;
        let original = analyze(&fixture).await.unwrap();
        assert_eq!(original.original().connection(), "local-evidence");
        assert_eq!(original.original().read().description, source);
        assert!(original.original().read().is_valid());
        assert_eq!(original.original().bytes_read(), fixture.original_bytes());
        assert_eq!(original.original().collected_from(), fixture.manifest.started_at);
        assert_eq!(Some(original.original().collected_until()), fixture.manifest.finished_at.as_deref());
        let report = section(&original);
        let coverage = &source.observation.snapshot().unwrap().sources[0];
        assert_eq!(report.header.sources[0].state, Some(coverage.state));
        if coverage.state != SourceState::Unavailable {
            assert_eq!(report.value("source_rows"), Some(&culprit_model::Counter::new(coverage.records.into()).into()));
            assert_eq!(report.header.observed_rows, Some(coverage.records));
        }
        if let Some(first) = report.body.entries.first() {
            let limit = first.value("current_max_log_rate_bps").unwrap().shown();
            assert!(matches!(limit.as_str(), "9007199254740993 B/s" | "0 B/s"));
            assert_eq!(first.value("last_reported_time_without_offset").unwrap().shown(), "2026-11-18T12:00:00.003");
        }
        let recomputed = culprit_core::analysis::labelled::explain_captured(
            culprit_mssql_portable::capture::LabelledSection::HyperscaleLogComponents,
            original.original().read(),
        )
        .unwrap();
        assert_eq!(serde_json::to_value(report).unwrap(), serde_json::to_value(recomputed).unwrap());
    }
}
#[tokio::test]
async fn corrupt_or_unconfirmed_components_refuse_instead_of_falling_back_to_an_empty_report() {
    for failure in ["corrupt", "unconfirmed"] {
        let (source, rows) = hyperscale_log_component_evidence_cases().remove(0);
        let shutdown = if failure == "unconfirmed" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent };
        let fixture = LocalCaptureFixture::with_shutdown(source, rows, shutdown).await;
        if failure == "corrupt" {
            let file = fixture.capture_directory.join(&fixture.manifest.files[0].file);
            let before = std::fs::read_to_string(&file).unwrap();
            let changed = before.replace("9007199254740993", "9007199254740994");
            assert_ne!(before, changed);
            assert_eq!(before.len(), changed.len());
            std::fs::write(file, changed).unwrap();
        }
        assert!(analyze(&fixture).await.is_err(), "{failure}");
    }
}
#[tokio::test]
async fn component_analysis_cannot_borrow_the_operational_dataset_or_a_foreign_connection() {
    let (source, rows) = hyperscale_log_component_evidence_cases().remove(0);
    let fixture = LocalCaptureFixture::snapshot(source, rows).await;
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        CompletedCaptureBudget::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    for (connection, analysis) in [
        (
            "local-evidence",
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                culprit_mssql_portable::capture::LabelledSection::MemoryClerks,
            )),
        ),
        (
            "other-connection",
            LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                culprit_mssql_portable::capture::LabelledSection::HyperscaleLogComponents,
            )),
        ),
    ] {
        let guard = OperationGuard::new(reader.timeout()).unwrap();
        assert!(
            reader
                .analyze(LocalCaptureRequest {
                    route: Some(fixture_route(connection)),
                    connection,
                    observation_id: &fixture.manifest.capture.observation_id,
                    analysis,
                    operation: guard.handle()
                })
                .await
                .is_err()
        );
    }
    assert_eq!(section(&analyze(&fixture).await.unwrap()).header.status, SectionStatus::Collected);
}
