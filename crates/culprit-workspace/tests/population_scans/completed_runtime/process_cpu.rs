use super::*;
use crate::capture_fixtures::instance_resources::process_cpu_profile::ProcessCpuIntervalCase;
use crate::capture_fixtures::instance_resources::process_cpu_profile::process_cpu_interval_evidence;
use culprit_core::telemetry::NativeDataset;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::SourceShutdown;

#[tokio::test]
async fn two_explicit_cpu_originals_share_one_scan_owner_and_survive_offline_report_recovery() {
    let [(a, ar), (b, br)] = process_cpu_interval_evidence(ProcessCpuIntervalCase::Exact);
    let first = Captured::from_source("shop", a.clone(), ar).await;
    let second = first.next(b.clone(), br).await;
    let (_home, workspace, state) = second.workspace(snapshots(), SourceShutdown::Quiescent);
    let cancellation = CollectionCancellation::default();
    let left = first.outbox.delivery();
    let right = second.outbox.delivery();
    let mut x = first.input(&left, &cancellation);
    x.analysis = CompletedCaptureAnalysis::from_dataset(
        culprit_core::LocalCaptureAnalysisKind::Mssql(
            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::InstanceResources,
        ),
        culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
            culprit_mssql_portable::capture::MssqlDataset::ProcessCpu,
        )),
    );
    let mut y = second.input(&right, &cancellation);
    y.analysis = CompletedCaptureAnalysis::from_dataset(
        culprit_core::LocalCaptureAnalysisKind::Mssql(
            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::InstanceResources,
        ),
        culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
            culprit_mssql_portable::capture::MssqlDataset::ProcessCpu,
        )),
    );
    let result = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_populations_with_completed_captures(
                "shop",
                &options(),
                vec![x, y],
                CompletedCaptureBudget { max_rows: 14, ..Default::default() },
                operation,
            )
            .await
    })
    .await
    .unwrap();
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
    assert_eq!(state.active.load(Ordering::SeqCst), 0);
    assert_eq!(culprit_core::facts::mssql::PROCESS_CPU_ORIGINALS.iter(&result.requested.snapshot).count(), 2);
    let report = result.requested.sections.instance_resources().unwrap();
    assert!(report.process_cpu_interval.as_ref().unwrap().available);
    assert!(
        result
            .populations
            .iter()
            .all(|report| culprit_core::facts::mssql::PROCESS_CPU_ORIGINALS.iter(&report.snapshot).next().is_none())
    );
    let expected = serde_json::to_value(report).unwrap();
    let id = result.requested.snapshot.id.clone();
    drop(first);
    drop(second);
    assert_eq!(
        serde_json::to_value(workspace.reports().at("shop", &id).unwrap().sections.instance_resources()).unwrap(),
        expected
    );
}
#[tokio::test]
async fn plural_row_or_byte_exhaustion_and_any_pre_cancelled_original_refuse_before_native_acquisition() {
    let [(a, ar), (b, br)] = process_cpu_interval_evidence(ProcessCpuIntervalCase::Exact);
    let first = Captured::from_source("shop", a, ar).await;
    let second = first.next(b, br).await;
    for (rows, bytes, cancelled) in [(13, 8 * 1024 * 1024, false), (14, 1, false), (14, 8 * 1024 * 1024, true)] {
        let (_home, workspace, state) = second.workspace(snapshots(), SourceShutdown::Quiescent);
        let c = CollectionCancellation::default();
        let second_c = CollectionCancellation::default();
        if cancelled {
            second_c.cancel();
        }
        let left = first.outbox.delivery();
        let right = second.outbox.delivery();
        let mut x = first.input(&left, &c);
        x.analysis = CompletedCaptureAnalysis::from_dataset(
            culprit_core::LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::InstanceResources,
            ),
            culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
                culprit_mssql_portable::capture::MssqlDataset::ProcessCpu,
            )),
        );
        let mut y = second.input(&right, &second_c);
        y.analysis = CompletedCaptureAnalysis::from_dataset(
            culprit_core::LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::InstanceResources,
            ),
            culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
                culprit_mssql_portable::capture::MssqlDataset::ProcessCpu,
            )),
        );
        assert!(
            crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| workspace
                .scan_populations_with_completed_captures(
                    "shop",
                    &options(),
                    vec![x, y],
                    CompletedCaptureBudget { max_rows: rows, max_bytes: bytes, ..Default::default() },
                    operation
                )
                .await)
            .await
            .is_err()
        );
        assert_eq!(state.factories.load(Ordering::SeqCst), 0);
        assert_eq!(state.acquisitions.load(Ordering::SeqCst), 0);
    }
}
#[tokio::test]
async fn conflicting_completed_cpu_attempts_are_rejected_before_any_factory_or_original_read() {
    let [(a, ar), _] = process_cpu_interval_evidence(ProcessCpuIntervalCase::Exact);
    let original = Captured::from_source("shop", a, ar).await;
    let delivery = original.outbox.delivery();
    let cancellation = CollectionCancellation::default();
    let mut conflict = original.attempt.clone();
    conflict.manifest_sha256 = Some("b".repeat(64));
    let mut first = original.input(&delivery, &cancellation);
    first.analysis = CompletedCaptureAnalysis::from_dataset(
        culprit_core::LocalCaptureAnalysisKind::Mssql(
            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::InstanceResources,
        ),
        culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
            culprit_mssql_portable::capture::MssqlDataset::ProcessCpu,
        )),
    );
    let second = CompletedCaptureScanInput {
        analysis: CompletedCaptureAnalysis::from_dataset(
            culprit_core::LocalCaptureAnalysisKind::Mssql(
                culprit_core::local_capture_analysis::MssqlCaptureAnalysis::InstanceResources,
            ),
            culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
                culprit_mssql_portable::capture::MssqlDataset::ProcessCpu,
            )),
        ),
        attempt: &conflict,
        ..original.input(&delivery, &cancellation)
    };
    let (_home, workspace, state) = original.workspace(snapshots(), SourceShutdown::Quiescent);
    let error = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_captures(
                "shop",
                &options(),
                vec![first, second],
                CompletedCaptureBudget::default(),
                operation,
            )
            .await
    })
    .await
    .unwrap_err();
    assert_eq!(error.detail, Some(culprit_model::error::ErrorDetail::Delivery(DeliveryProblem::Conflict)));
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn exact_repeated_originals_remain_idempotent_without_an_invented_two_point_interval() {
    let [(a, rows), _] = process_cpu_interval_evidence(ProcessCpuIntervalCase::Exact);
    let original = Captured::from_source("shop", a, rows).await;
    let delivery = original.outbox.delivery();
    let cancellation = CollectionCancellation::default();
    let mut first = original.input(&delivery, &cancellation);
    first.analysis = CompletedCaptureAnalysis::from_dataset(
        culprit_core::LocalCaptureAnalysisKind::Mssql(
            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::InstanceResources,
        ),
        culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
            culprit_mssql_portable::capture::MssqlDataset::ProcessCpu,
        )),
    );
    let mut second = original.input(&delivery, &cancellation);
    second.analysis = CompletedCaptureAnalysis::from_dataset(
        culprit_core::LocalCaptureAnalysisKind::Mssql(
            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::InstanceResources,
        ),
        culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
            culprit_mssql_portable::capture::MssqlDataset::ProcessCpu,
        )),
    );
    let (_home, workspace, state) = original.workspace(snapshots(), SourceShutdown::Quiescent);
    let result = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_captures(
                "shop",
                &options(),
                vec![first, second],
                CompletedCaptureBudget { max_rows: 14, ..Default::default() },
                operation,
            )
            .await
    })
    .await
    .unwrap();
    assert_eq!(culprit_core::facts::mssql::PROCESS_CPU_ORIGINALS.iter(&result.snapshot).count(), 1);
    assert!(!result.sections.instance_resources().unwrap().process_cpu_interval.as_ref().unwrap().available);
    assert_eq!(state.factories.load(Ordering::SeqCst), 1);
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn expired_original_worker_queue_does_not_open_the_native_scan_factory() {
    use culprit_model::limits::OperationGuard;
    use culprit_workspace::collector::outbox::CompletedCaptureLookup;
    use std::time::Duration;
    let [(source, rows), _] = process_cpu_interval_evidence(ProcessCpuIntervalCase::Exact);
    let original = Captured::from_source("shop", source, rows).await;
    let delivery = original.outbox.delivery();
    let blocking_delivery = delivery.clone();
    let observation = original.attempt.capture.observation_id.clone();
    let connection_id = original.route.id.clone();
    let (worker_entered, entered) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::channel();
    let holding = tokio::spawn(async move {
        let guard = OperationGuard::new(Duration::from_secs(5)).unwrap();
        let operation = guard.handle();
        blocking_delivery
            .with_completed_snapshot(
                CompletedCaptureLookup { connection_id: &connection_id, observation_id: &observation },
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ProcessCpu)),
                CompletedCaptureBudget::default(),
                operation,
                guard,
                move |_| {
                    worker_entered.send(()).expect("queue test must be waiting for the worker");
                    wait.recv_timeout(Duration::from_secs(1)).map_err(|_| CollectionStop::TimedOut.error())
                },
            )
            .await
    });
    if entered.await.is_err() {
        panic!("capture worker exited before acquiring the original: {:?}", holding.await.unwrap());
    }
    let cancellation = CollectionCancellation::default();
    let mut input = original.input(&delivery, &cancellation);
    input.analysis = CompletedCaptureAnalysis::from_dataset(
        culprit_core::LocalCaptureAnalysisKind::Mssql(
            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::InstanceResources,
        ),
        culprit_core::telemetry::SnapshotDataset::Native(NativeDataset::Mssql(
            culprit_mssql_portable::capture::MssqlDataset::ProcessCpu,
        )),
    );
    let (_home, workspace, state) = original.workspace(snapshots(), SourceShutdown::Quiescent);
    let outcome = crate::observed::run(&workspace, culprit_core::ProviderReadKind::Scan, async |operation| {
        workspace
            .scan_with_completed_captures(
                "shop",
                &options(),
                vec![input],
                CompletedCaptureBudget { timeout: Duration::from_millis(50), ..Default::default() },
                operation,
            )
            .await
    })
    .await;
    // Release and await the SAME local worker before inspecting failure, even when the facade failed.
    let release_result = release.send(());
    let settled = holding.await.unwrap();
    assert!(release_result.is_ok());
    settled.unwrap();
    assert_eq!(
        outcome.unwrap_err().detail,
        Some(culprit_model::error::ErrorDetail::CollectionStopped(CollectionStop::TimedOut))
    );
    assert_eq!(state.factories.load(Ordering::SeqCst), 0);
    assert_eq!(state.acquisitions.load(Ordering::SeqCst), 0);
}
