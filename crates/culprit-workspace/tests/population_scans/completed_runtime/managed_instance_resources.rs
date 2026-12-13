use super::*;
use crate::capture_fixtures::managed_instance_resources::ManagedInstanceResourceCase;
use crate::capture_fixtures::managed_instance_resources::managed_instance_resource_case;
use culprit_model::coverage::SourceState;
use culprit_protocol::SourceShutdown;
use culprit_protocol::provider_observation::ProviderReadKind;
#[tokio::test]
async fn selected_original_mi_history_settles_once_and_survives_source_free_saved_report_reanalysis() {
    for case in ManagedInstanceResourceCase::ALL {
        let (source, rows) = managed_instance_resource_case(case);
        let captured = Captured::from_source("shop", source.clone(), rows).await;
        let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
        let result = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_populations_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Mssql(
                            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::ManagedInstanceResources,
                        )),
                        ..captured.input(&captured.outbox.delivery(), &CollectionCancellation::default())
                    },
                    operation,
                )
                .await
        })
        .await
        .unwrap();
        let Some(RecordedManagedInstanceResourceRead::Captured { read }) =
            culprit_core::facts::mssql::managed_instance_resources(&result.requested.snapshot)
        else {
            panic!()
        };
        assert!(read.is_valid());
        assert_eq!(read.description, source);
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
        assert!(
            result.populations.iter().all(|report| culprit_core::facts::mssql::managed_instance_resources(
                &report.snapshot
            )
            .is_none()
                && report.sections.managed_instance_resources().is_none())
        );
        let expected = serde_json::to_value(result.requested.sections.managed_instance_resources()).unwrap();
        let id = result.requested.snapshot.id.clone();
        drop(captured);
        let replay = workspace.reports().at("shop", &id).unwrap();
        assert_eq!(serde_json::to_value(replay.sections.managed_instance_resources()).unwrap(), expected);
        assert_eq!(
            *culprit_workspace::reports::displayed_detail(
                &serde_json::to_value(culprit_workspace::reports::display(&replay)).unwrap(),
                "native",
                "managed_instance_resources"
            )
            .unwrap(),
            expected
        );
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
        let roster = workspace.roster();
        let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
        let shared = culprit_core::redact::redact_snapshot_in(
            &culprit_core::ResolvedSnapshot::open(&replay.snapshot, roster, owner).unwrap(),
        )
        .unwrap();
        let shared = culprit_core::analysis::analyze_admitted(shared, &[], roster, owner).unwrap();
        let report = shared.sections.managed_instance_resources().unwrap();
        assert_eq!(report.source_state, SourceState::Unavailable);
        assert!(report.intervals.is_empty());
        assert!(report.native_rows.is_none() && report.observed_at.is_none());
    }
}
#[tokio::test]
async fn a_foreign_original_receipt_or_connection_is_refused_before_any_scan_factory_opens() {
    let (source, rows) = managed_instance_resource_case(ManagedInstanceResourceCase::Complete);
    let captured = Captured::from_source("foreign-saved-connection", source, rows).await;
    let (_home, workspace, state) = workspace(snapshots(), SourceShutdown::Quiescent);
    let result = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                CompletedCaptureScanInput {
                    analysis: CompletedCaptureAnalysis::new(culprit_core::LocalCaptureAnalysisKind::Mssql(
                        culprit_core::local_capture_analysis::MssqlCaptureAnalysis::ManagedInstanceResources,
                    )),
                    ..captured.input(&captured.outbox.delivery(), &CollectionCancellation::default())
                },
                operation,
            )
            .await
    })
    .await;
    assert!(result.is_err());
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
}
