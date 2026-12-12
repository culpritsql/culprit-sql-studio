use super::*;
use culprit_collector_host::analytical::test_support::{LocalCaptureFixture, SourceAcquisitionCase};
use culprit_core::{HistoricalSourceOverhead, RecordedSourceAcquisition, limits::OperationGuard};
use culprit_workspace::{
    LocalCaptureAnalysisKind, LocalCaptureReader, LocalCaptureRequest, LocalCapturedAnalysis, OutboxCaptureReader,
};
async fn read(
    connection: &str,
    route: LocalCaptureRoute<'_>,
    fixture: &LocalCaptureFixture,
) -> Box<culprit_workspace::LocalSourceOverhead> {
    let reader = OutboxCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        Default::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    let result = reader
        .analyze(LocalCaptureRequest {
            route: Some(route),
            connection,
            observation_id: &fixture.manifest.capture.observation_id,
            analysis: LocalCaptureAnalysisKind::SourceOverhead,
            operation: guard.handle(),
        })
        .await
        .unwrap();
    let LocalCapturedAnalysis::SourceOverhead(result) = result else { panic!() };
    result
}
#[tokio::test]
async fn foreign_journal_connection_cannot_attach_to_a_scan_even_when_the_current_database_has_matching_labels() {
    let fixture = LocalCaptureFixture::source_acquisition(SourceAcquisitionCase::Failed).await;
    let (home, workspace, state) = workspace(snapshots(), SourceShutdown::Quiescent);
    let captured = read("local-evidence", local_capture_fixture_route("local-evidence"), &fixture).await;
    // Existing workspace fixture's saved label is shop, while the local journal's label must remain exact.
    assert!(
        crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| workspace
            .scan_with_captured_evidence(
                "shop",
                &options(),
                None,
                culprit_workspace::CapturedEvidenceInput::SourceOverhead(*captured),
                operation
            )
            .await)
        .await
        .is_err()
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    drop(home);
}

#[tokio::test]
async fn sealed_success_and_failure_history_attach_after_shutdown_and_reread_offline_without_current_database_identity()
{
    for case in [SourceAcquisitionCase::Complete, SourceAcquisitionCase::Failed] {
        let mut snapshot = snapshots().requested;
        snapshot.identity = None;
        snapshot.runtime_populations = None;
        // An unidentified scan cannot assert that separate native populations share its database.
        let current = PopulationSnapshots { requested: snapshot, populations: vec![], catalog: None };
        let (_home, workspace, state) = workspace(current, SourceShutdown::Quiescent);
        let saved = workspace.agent_read("shop").unwrap();
        let route = saved.local_capture_route();
        let fixture = LocalCaptureFixture::source_acquisition_on(
            "shop",
            case,
            Some(culprit_collector_host::outbox::CaptureRoute { id: route.id, generation: route.generation }),
        )
        .await;
        let captured = read("shop", route, &fixture).await;
        let expected = captured.original().unwrap().clone();
        let report = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_with_captured_evidence(
                    "shop",
                    &options(),
                    None,
                    culprit_workspace::CapturedEvidenceInput::SourceOverhead(*captured),
                    operation,
                )
                .await
        })
        .await
        .unwrap();
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
        let acquisitions = report.snapshot.source_acquisitions_vec();
        let [RecordedSourceAcquisition::Captured { original }] = acquisitions.as_slice() else { panic!() };
        assert_eq!(original.as_ref(), &expected);
        let [HistoricalSourceOverhead::Available { report: view, .. }] = report.source_acquisitions.as_slice() else {
            panic!()
        };
        assert_eq!(view.evidence, expected.summary);
        if case == SourceAcquisitionCase::Failed {
            assert!(view.evidence.engine.is_none());
        }
        let id = report.snapshot.id.clone();
        let expected_view = serde_json::to_value(&report.source_acquisitions).unwrap();
        drop(fixture);
        let reopened = workspace.report_at("shop", &id).unwrap();
        assert_eq!(serde_json::to_value(&reopened.source_acquisitions).unwrap(), expected_view);
        assert_eq!(
            serde_json::to_value(culprit_workspace::reports::display(&reopened)).unwrap()["source_acquisitions"],
            expected_view
        );
        assert_eq!(state.factories.load(Ordering::SeqCst), 1, "saved reanalysis starts no new provider");
        for contents in [
            culprit_workspace::export::report_markdown_in(
                &crate::fixture_admission::admit_report(&reopened),
                &Default::default(),
            )
            .unwrap(),
            culprit_workspace::export::report_html_in(
                &crate::fixture_admission::admit_report(&reopened),
                &Default::default(),
            )
            .unwrap(),
        ] {
            assert!(!contents.contains(&expected.manifest_sha256));
            assert!(!contents.contains(&expected.fingerprint));
            assert!(!contents.contains(&expected.summary.capture.observation_id));
        }
        let roster = workspace.roster();
        let owner = roster.require(&culprit_core::engine_ids::MSSQL).unwrap();
        let shared = culprit_core::redact::redact_snapshot_in(
            &culprit_core::ResolvedSnapshot::open(&reopened.snapshot, roster, owner).unwrap(),
        )
        .unwrap();
        let shared = culprit_core::analysis::analyze_admitted(shared, &[], roster, owner).unwrap();
        assert!(matches!(shared.source_acquisitions.as_slice(), [HistoricalSourceOverhead::Unavailable { .. }]));
    }
}

async fn read_by_id(
    route: &culprit_workspace::LocalCaptureScan<'_>,
    fixture: &LocalCaptureFixture,
) -> culprit_workspace::LocalCaptureById {
    use culprit_workspace::LocalCaptureIdReader;
    let reader = culprit_workspace::OutboxLocalCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        Default::default(),
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    reader.analyze(route.request(&fixture.manifest.capture.observation_id, guard.handle())).await.unwrap()
}

#[tokio::test]
async fn by_id_attach_admits_a_sealed_failed_capture_only_on_the_saved_route_and_generation_that_took_it() {
    let (_home, workspace, state) = workspace(snapshots(), SourceShutdown::Quiescent);
    let current = workspace.agent_read("shop").unwrap().local_capture_route().generation.to_owned();
    let route = workspace.capture_local_scan("shop", culprit_workspace::ScanAttachment::SOURCE_OVERHEAD).unwrap();
    let saved_id = route.saved_id().to_owned();
    let fixture = LocalCaptureFixture::source_acquisition_on(
        "shop",
        SourceAcquisitionCase::Failed,
        Some(culprit_collector_host::outbox::CaptureRoute { id: &saved_id, generation: &current }),
    )
    .await;

    // Positive control: the route and generation that took the capture attach it; the view keeps no engine.
    let captured = read_by_id(&route, &fixture).await;
    let report = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        route.attach(&options(), None, captured, operation).await
    })
    .await
    .unwrap();
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    let [HistoricalSourceOverhead::Available { report: view, .. }] = report.source_acquisitions.as_slice() else {
        panic!()
    };
    assert!(view.evidence.engine.is_none());

    // A newer generation of the same saved row cannot attach the engine-less capture taken under the older one.
    workspace.set_agent_access("shop", culprit_workspace::AgentAccess::Query).unwrap();
    assert_ne!(workspace.agent_read("shop").unwrap().local_capture_route().generation, current);
    let route = workspace.capture_local_scan("shop", culprit_workspace::ScanAttachment::SOURCE_OVERHEAD).unwrap();
    assert_eq!(route.saved_id(), saved_id);
    let captured = read_by_id(&route, &fixture).await;
    let error = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        route.attach(&options(), None, captured, operation).await
    })
    .await
    .unwrap_err();
    assert_eq!(
        error.detail,
        Some(culprit_core::ErrorDetail::Delivery(culprit_core::telemetry::DeliveryProblem::InvalidContract))
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), 1, "a refused attachment opens no provider");
}
