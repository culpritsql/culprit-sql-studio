use super::*;
use crate::capture_fixtures::index_configuration::{
    IndexConfigurationCase, index_configuration_evidence, plant_filter,
};
use culprit_core::{Report, telemetry::RecordedOperationalRead};
use culprit_model::plan::digest;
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
                        ..captured.input(&captured.outbox.delivery(), &CancellationToken::new())
                    },
                    operation,
                )
                .await
        })
        .await
        .unwrap();
        let configs =
            culprit_mssql::facts::scan::SavedOriginals::IndexConfigurations.copies(&result.requested.snapshot);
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
        assert!(result.populations.iter().all(|report| {
            culprit_mssql::facts::scan::SavedOriginals::IndexConfigurations.iter(&report.snapshot).next().is_none()
        }));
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
/// A report that holds these rows as a captured read, and its shared copy.
async fn scan_and_share(source: CollectionDescription, rows: Vec<TelemetryRecord>) -> (Box<Report>, Report) {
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
                    ..captured.input(&captured.outbox.delivery(), &CancellationToken::new())
                },
                operation,
            )
            .await
    })
    .await
    .unwrap();
    let shared = shared_replay(&workspace, &report);
    assert_same_section(shared.sections.index_configuration(), report.sections.index_configuration());
    (report, shared)
}
#[tokio::test]
async fn a_shared_scan_keeps_the_captured_read_and_what_it_says() {
    let (source, rows) = index_configuration_evidence(IndexConfigurationCase::Mixed);
    let (report, shared) = scan_and_share(source, rows).await;
    assert_eq!(
        culprit_mssql::facts::scan::SavedOriginals::IndexConfigurations.copies(&shared.snapshot),
        culprit_mssql::facts::scan::SavedOriginals::IndexConfigurations.copies(&report.snapshot)
    );
}
#[tokio::test]
async fn a_shared_scan_hides_the_digest_of_a_filters_sql_and_says_it_is_a_copy() {
    let sql = "([Status]=N'planted')";
    let (source, mut rows) = index_configuration_evidence(IndexConfigurationCase::Mixed);
    plant_filter(&mut rows, sql);
    let (report, shared) = scan_and_share(source, rows).await;
    let digest = digest(sql.as_bytes());
    assert!(serde_json::to_string(&report.snapshot).unwrap().contains(&digest));
    assert!(!serde_json::to_string(&shared.snapshot).unwrap().contains(&digest));
    let read = |report: &Report| {
        let RecordedOperationalRead::Captured { read } =
            culprit_mssql::facts::scan::SavedOriginals::IndexConfigurations.copies(&report.snapshot).remove(0)
        else {
            panic!("the read is missing")
        };
        read
    };
    let (original, copy) = (read(&report), read(&shared));
    assert!(copy.is_valid() && copy.origin.shared_copy && !original.origin.shared_copy);
    assert_ne!(copy.origin.positions[0], original.origin.positions[0]);
    assert_eq!(copy.origin.positions[1..], original.origin.positions[1..]);
    assert_eq!(copy.observations[1..], original.observations[1..]);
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
        assert!(workspace.reports().history("shop").unwrap().reports.is_empty());
    }
}
