use super::*;
use crate::capture_fixtures::index_configuration::IndexConfigurationCase;
use crate::capture_fixtures::index_configuration::index_configuration_evidence;
use culprit_model::coverage::SourceState;
use culprit_protocol::SourceShutdown;
use culprit_protocol::provider_observation::ProviderReadKind;

#[tokio::test]
async fn original_catalog_configuration_survives_scan_shutdown_and_saved_reanalysis_without_recovery() {
    for case in IndexConfigurationCase::ALL {
        let (source, rows) = index_configuration_evidence(case);
        let dataset = source.observation.snapshot().unwrap().dataset;
        let captured = Captured::from_source("shop", source.clone(), rows).await;
        let (_home, workspace, state) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
        let result = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_populations_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        analysis: CompletedCaptureAnalysis::from_dataset(
                            culprit_core::LocalCaptureAnalysisKind::Mssql(
                                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::IndexConfiguration,
                            ),
                            dataset,
                        ),
                        ..captured.input(&captured.outbox.delivery(), &CollectionCancellation::default())
                    },
                    operation,
                )
                .await
        })
        .await
        .unwrap();
        let configs = culprit_core::facts::mssql::INDEX_CONFIGURATIONS.copies(&result.requested.snapshot);
        let [RecordedOperationalRead::Captured { read }] = configs.as_slice() else { panic!() };
        assert_eq!(read.description, source);
        assert!(read.is_valid());
        let expected_context = read.context().unwrap();
        let originals = result
            .requested
            .sections
            .index_configuration()
            .unwrap()
            .iter()
            .filter(|report| report.context.is_some())
            .collect::<Vec<_>>();
        let [original] = originals.as_slice() else { panic!() };
        assert_eq!(original.context.as_ref().unwrap(), &expected_context);
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
        assert!(
            result
                .populations
                .iter()
                .all(|report| culprit_core::facts::mssql::INDEX_CONFIGURATIONS.iter(&report.snapshot).next().is_none())
        );
        let expected = serde_json::to_value(result.requested.sections.index_configuration().unwrap()).unwrap();
        let id = result.requested.snapshot.id.clone();
        drop(captured);
        let replay = workspace.reports().at("shop", &id).unwrap();
        assert_eq!(serde_json::to_value(replay.sections.index_configuration().unwrap()).unwrap(), expected);
        assert_eq!(
            *culprit_workspace::reports::displayed_detail(
                &serde_json::to_value(culprit_workspace::reports::display(&replay)).unwrap(),
                "native",
                "index_configuration"
            )
            .unwrap(),
            expected
        );
        assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    }
}
#[tokio::test]
async fn sharing_withdraws_each_original_catalog_proof_while_scan_configuration_remains_independent() {
    let (source, rows) = index_configuration_evidence(IndexConfigurationCase::Mixed);
    let captured = Captured::from_source("shop", source, rows).await;
    let (_home, workspace, _) = captured.workspace(snapshots(), SourceShutdown::Quiescent);
    let report = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_capture(
                "shop",
                &options(),
                CompletedCaptureScanInput {
                    analysis: CompletedCaptureAnalysis::from_dataset(
                        culprit_core::LocalCaptureAnalysisKind::Mssql(
                            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::IndexConfiguration,
                        ),
                        SnapshotDataset::Indexes,
                    ),
                    ..captured.input(&captured.outbox.delivery(), &CollectionCancellation::default())
                },
                operation,
            )
            .await
    })
    .await
    .unwrap();
    let roster = workspace.roster();
    let owner = roster.require(&culprit_portable_roster::engine_ids::MSSQL).unwrap();
    let snapshot = culprit_core::redact::redact_snapshot_in(
        &culprit_core::ResolvedSnapshot::open(&report.snapshot, roster, owner).unwrap(),
    )
    .unwrap();
    assert!(matches!(
        culprit_core::facts::mssql::INDEX_CONFIGURATIONS.copies(&snapshot).as_slice(),
        [RecordedOperationalRead::Unavailable { .. }]
    ));
    let replay = culprit_core::analysis::analyze_admitted(
        serde_json::from_slice(&serde_json::to_vec(&snapshot).unwrap()).unwrap(),
        &[],
        roster,
        owner,
    )
    .unwrap();
    let withdrawn =
        replay.sections.index_configuration().unwrap().iter().find(|report| report.dataset.is_none()).unwrap();
    assert!(withdrawn.entries.is_empty() && withdrawn.context.is_none());
    assert_eq!(withdrawn.native_rows, None);
    assert_eq!(withdrawn.source_state, Some(SourceState::Unavailable));
    let raw = serde_json::to_string(&culprit_core::facts::mssql::INDEX_CONFIGURATIONS.copies(&snapshot)).unwrap();
    for key in ["manifest_sha256", "source_sha256", "observation_key", "9007199254740994", "epoch"] {
        assert!(!raw.contains(key), "{key}");
    }
}
#[tokio::test]
async fn unconfirmed_scan_and_cancelled_original_never_attach_catalog_configuration() {
    for cause in ["cancelled", "unconfirmed"] {
        let (source, rows) = index_configuration_evidence(IndexConfigurationCase::Heap);
        let captured = Captured::from_source("shop", source, rows).await;
        let (_home, workspace, state) = captured.workspace(
            snapshots(),
            if cause == "unconfirmed" { SourceShutdown::Unconfirmed } else { SourceShutdown::Quiescent },
        );
        let cancellation = CollectionCancellation::default();
        if cause == "cancelled" {
            cancellation.cancel();
        }
        let result = crate::observed::run(&workspace, ProviderReadKind::Scan, async |operation| {
            workspace
                .scan_with_completed_capture(
                    "shop",
                    &options(),
                    CompletedCaptureScanInput {
                        analysis: CompletedCaptureAnalysis::from_dataset(
                            culprit_core::LocalCaptureAnalysisKind::Mssql(
                                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::IndexConfiguration,
                            ),
                            SnapshotDataset::Tables,
                        ),
                        ..captured.input(&captured.outbox.delivery(), &cancellation)
                    },
                    operation,
                )
                .await
        })
        .await;
        assert!(result.is_err(), "{cause}");
        assert_eq!(state.active.load(Ordering::SeqCst), 0);
        assert!(workspace.reports().history("shop").unwrap().is_empty());
    }
}
