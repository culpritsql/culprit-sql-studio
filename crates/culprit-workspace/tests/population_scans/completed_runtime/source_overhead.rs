use super::*;
use culprit_core::{HistoricalSourceOverhead, RecordedSourceAcquisition};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::limits::OperationGuard;
use culprit_native_collector::collector::analytical::test_support::{LocalCaptureFixture, SourceAcquisitionCase};
use culprit_protocol::SourceShutdown;
use culprit_protocol::provider_observation::ProviderReadKind;
#[tokio::test]
async fn foreign_journal_connection_cannot_attach_to_a_scan_even_when_the_current_database_has_matching_labels() {
    let (_home, workspace, state) = workspace(snapshots(), SourceShutdown::Quiescent);
    let (_other_home, foreign, _) = super::workspace(snapshots(), SourceShutdown::Quiescent);
    let grant = foreign.agent_read("shop").unwrap();
    let binding = grant.local_capture_route();
    let fixture = LocalCaptureFixture::source_acquisition_on(
        "shop",
        SourceAcquisitionCase::Failed,
        Some(culprit_native_collector::collector::outbox::CaptureRoute {
            id: binding.id,
            generation: binding.generation,
        }),
    )
    .await;
    let route = foreign.capture_local_scan("shop", ScanAttachment::SOURCE_OVERHEAD).unwrap();
    let captured = read_by_id(&route, &fixture).await;
    let error = attach(&workspace, "shop", ScanAttachment::SOURCE_OVERHEAD, captured).await.unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::InvalidContract)));
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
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
            Some(culprit_native_collector::collector::outbox::CaptureRoute {
                id: route.id,
                generation: route.generation,
            }),
        )
        .await;
        let scan = workspace.capture_local_scan("shop", ScanAttachment::SOURCE_OVERHEAD).unwrap();
        let captured = read_by_id(&scan, &fixture).await;
        let LocalCapturedAnalysis::SourceOverhead(source) = captured.analysis() else { panic!("source overhead") };
        let expected = source.original().unwrap().clone();
        let report = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            scan.attach(&options(), None, captured, operation).await
        })
        .await
        .unwrap();
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
        let acquisitions = report.snapshot.source_acquisitions_vec();
        let [RecordedSourceAcquisition::Captured { read: original }] = acquisitions.as_slice() else { panic!() };
        assert_eq!(original.as_ref(), &expected);
        let [HistoricalSourceOverhead::Available { report: view, .. }] =
            report.sections.source_acquisitions().unwrap_or_default()
        else {
            panic!()
        };
        assert_eq!(view.evidence, expected.summary);
        if case == SourceAcquisitionCase::Failed {
            assert!(view.evidence.engine.is_none());
        }
        let id = report.snapshot.id.clone();
        let expected_view = serde_json::to_value(report.sections.source_acquisitions().unwrap_or_default()).unwrap();
        drop(fixture);
        let reopened = workspace.reports().at("shop", &id).unwrap();
        assert_eq!(serde_json::to_value(reopened.sections.source_acquisitions().unwrap()).unwrap(), expected_view);
        assert_eq!(
            *culprit_workspace::reports::displayed_detail(
                &serde_json::to_value(culprit_workspace::reports::display(&reopened)).unwrap(),
                "shared",
                "source_acquisitions"
            )
            .unwrap(),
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
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let shared = culprit_core::redact::redact_snapshot_in(
            &culprit_core::ResolvedSnapshot::open(&reopened.snapshot, roster, owner).unwrap(),
        )
        .unwrap();
        let shared = culprit_core::analysis::analyze_admitted(shared, &[], roster, owner).unwrap();
        assert!(matches!(
            shared.sections.source_acquisitions().unwrap(),
            [HistoricalSourceOverhead::Unavailable { .. }]
        ));
    }
}

pub(super) async fn read_by_id(
    route: &culprit_workspace::LocalCaptureScan<'_>,
    fixture: &LocalCaptureFixture,
) -> culprit_workspace::LocalCaptureById {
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
        Some(culprit_native_collector::collector::outbox::CaptureRoute { id: &saved_id, generation: &current }),
    )
    .await;

    // Positive control: the route and generation that took the capture attach it; the view keeps no engine.
    let captured = read_by_id(&route, &fixture).await;
    let report = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        route.attach(&options(), None, captured, operation).await
    })
    .await
    .unwrap();
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    let [HistoricalSourceOverhead::Available { report: view, .. }] =
        report.sections.source_acquisitions().unwrap_or_default()
    else {
        panic!()
    };
    assert!(view.evidence.engine.is_none());

    // Hold a second verified result across the generation change.
    let old_route = workspace.capture_local_scan("shop", ScanAttachment::SOURCE_OVERHEAD).unwrap();
    let captured = read_by_id(&old_route, &fixture).await;
    // A newer generation of the same saved row cannot attach the engine-less capture taken under the older one.
    workspace.set_agent_access("shop", culprit_workspace::AgentAccess::Query).unwrap();
    assert_ne!(workspace.agent_read("shop").unwrap().local_capture_route().generation, current);
    let route = workspace.capture_local_scan("shop", culprit_workspace::ScanAttachment::SOURCE_OVERHEAD).unwrap();
    assert_eq!(route.saved_id(), saved_id);
    let reader = OutboxLocalCaptureReader::delivery(
        fixture.outbox.as_ref().unwrap().delivery(),
        Default::default(),
        Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    let guard = OperationGuard::new(reader.timeout()).unwrap();
    assert!(reader.analyze(route.request(&fixture.manifest.capture.observation_id, guard.handle())).await.is_err());
    let error = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        route.attach(&options(), None, captured, operation).await
    })
    .await
    .unwrap_err();
    assert_eq!(
        error.detail,
        Some(culprit_model::error::ErrorDetail::Delivery(
            culprit_model::error_detail::DeliveryProblem::InvalidContract
        ))
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), 1, "a refused attachment opens no provider");
}
