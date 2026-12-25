use super::*;
use crate::capture_fixtures::indexed_views::IndexedViewsCase;
use crate::capture_fixtures::indexed_views::indexed_views_evidence;
use culprit_protocol::SourceShutdown;
use culprit_protocol::provider_observation::ProviderReadKind;
#[tokio::test]
async fn original_view_catalog_is_authenticated_once_and_replayed_independently_of_current_scan_objects() {
    for case in IndexedViewsCase::ALL {
        let (source, rows) = indexed_views_evidence(case);
        let captured = Captured::from_source("shop", source.clone(), rows).await;
        let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
        let result = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_populations_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Mssql(
                            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::IndexedViews,
                        )),
                        ..captured.input(&captured.outbox.delivery(), &CancellationToken::new())
                    },
                    operation,
                )
                .await
        })
        .await
        .unwrap();
        let originals = culprit_core::facts::mssql::INDEXED_VIEW_ORIGINALS.copies(&result.requested.snapshot);
        let [RecordedOperationalRead::Captured { read }] = originals.as_slice() else { panic!() };
        assert_eq!(read.description, source);
        assert!(read.is_valid());
        assert_eq!(result.requested.sections.indexed_views().unwrap().len(), 1);
        assert_eq!(
            result.requested.sections.indexed_views().unwrap()[0].context.as_ref().unwrap(),
            &read.context().unwrap()
        );
        assert!(culprit_core::facts::mssql::indexed_views(&result.requested.snapshot).is_none());
        assert!(
            result.populations.iter().all(|report| culprit_core::facts::mssql::INDEXED_VIEW_ORIGINALS
                .iter(&report.snapshot)
                .next()
                .is_none())
        );
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
        let expected = serde_json::to_value(result.requested.sections.indexed_views().unwrap()).unwrap();
        let id = result.requested.snapshot.id.clone();
        drop(captured);
        let replay = workspace.reports().at("shop", &id).unwrap();
        assert_eq!(serde_json::to_value(replay.sections.indexed_views().unwrap()).unwrap(), expected);
        assert_eq!(
            *culprit_workspace::reports::displayed_detail(
                &serde_json::to_value(culprit_workspace::reports::display(&replay)).unwrap(),
                "native",
                "indexed_views"
            )
            .unwrap(),
            expected
        );
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    }
}
#[tokio::test]
async fn a_shared_scan_keeps_the_captured_read_and_what_it_says() {
    let (source, rows) = indexed_views_evidence(IndexedViewsCase::Present);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, _) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let report = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                CompletedCaptureScanInput {
                    analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Mssql(
                        culprit_core::local_capture_analysis::MssqlCaptureAnalysis::IndexedViews,
                    )),
                    ..captured.input(&captured.outbox.delivery(), &CancellationToken::new())
                },
                operation,
            )
            .await
    })
    .await
    .unwrap();
    let shared = shared_replay(&workspace, &report);
    assert_same_section(shared.sections.indexed_views(), report.sections.indexed_views());
    assert_eq!(
        culprit_core::facts::mssql::INDEXED_VIEW_ORIGINALS.copies(&shared.snapshot),
        culprit_core::facts::mssql::INDEXED_VIEW_ORIGINALS.copies(&report.snapshot)
    );
}
#[tokio::test]
async fn cancelled_or_unconfirmed_scan_cannot_persist_a_view_original_or_native_measurement() {
    for cause in ["cancelled", "unconfirmed"] {
        let (source, rows) = indexed_views_evidence(IndexedViewsCase::Present);
        let captured = Captured::from_source("shop", source, rows).await;
        let (_home, workspace, state) = captured.workspace(
            snapshots(),
            if cause == "unconfirmed" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent },
        );
        let cancellation = CancellationToken::new();
        if cause == "cancelled" {
            cancellation.cancel();
        }
        let result = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Mssql(
                            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::IndexedViews,
                        )),
                        ..captured.input(&captured.outbox.delivery(), &cancellation)
                    },
                    operation,
                )
                .await
        })
        .await;
        assert!(result.is_err(), "{cause}");
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    }
}
