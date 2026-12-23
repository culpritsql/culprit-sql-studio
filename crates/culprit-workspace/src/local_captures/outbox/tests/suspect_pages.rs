use super::*;
use crate::capture_fixtures::suspect_pages::SuspectPageHistoryCase;
use crate::capture_fixtures::suspect_pages::suspect_page_history_evidence;
use culprit_model::limits::OperationGuard;
#[tokio::test]
async fn original_suspect_history_analysis_preserves_nullable_and_unavailable_states_without_a_provider() {
    for case in SuspectPageHistoryCase::ALL {
        let (source, rows) = suspect_page_history_evidence(case);
        let fixture = LocalCaptureFixture::snapshot(source.clone(), rows).await;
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
                analysis: LocalCaptureAnalysisKind::Mssql(
                    culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
                        culprit_mssql_portable::capture::LabelledSection::SuspectPages,
                    ),
                ),
                operation: guard.handle(),
            })
            .await
            .unwrap();
        let LocalCapturedAnalysis::Snapshot(result) = result else { panic!() };
        let LocalSnapshotReport::Mssql(culprit_core::local_capture_analysis::MssqlSnapshotReport::Section {
            section: culprit_mssql_portable::capture::LabelledSection::SuspectPages,
            report,
        }) = result.report()
        else {
            panic!()
        };
        assert_eq!(result.original().read().description, source);
        assert!(result.original().read().is_valid());
        assert_eq!(report.header.sources[0].state, Some(source.observation.snapshot().unwrap().sources[0].state));
        let value = |key| report.value(key);
        use culprit_model::{Counter, SectionCell};
        if matches!(case, SuspectPageHistoryCase::Denied | SuspectPageHistoryCase::Unsupported) {
            assert!(value("retained_rows").is_none());
        }
        if case == SuspectPageHistoryCase::RepairedOnly {
            assert_eq!(value("retained_rows"), Some(&SectionCell::Counter { value: Counter::new(3) }));
            assert_eq!(value("active_rows"), Some(&SectionCell::Counter { value: Counter::new(0) }));
        }
    }
}
