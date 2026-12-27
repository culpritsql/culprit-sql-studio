use super::*;
use crate::collector::outbox::CompletedCaptureLookup;
use culprit_core::telemetry::NativeDataset;
use culprit_model::{
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
    plan::digest,
};
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::{
    CollectionStatus, CollectionTarget, DiagnosticCaptureRef, OutboxCaptureState, SourceShutdown,
    collector_fleet::DiagnosticAttemptReceipt,
};
use tokio_util::sync::CancellationToken;
mod hyperscale_log_components;
use crate::capture_fixtures::memory_clerks::MemoryClerkCase;
use crate::capture_fixtures::memory_clerks::memory_clerk_evidence;
use crate::collector::analytical::test_support::{LocalCaptureFixture, fixture_capture_route};
use culprit_model::SourceState;
use culprit_model::limits::OperationGuard;

async fn original() -> LocalCaptureFixture {
    let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
    LocalCaptureFixture::snapshot(source, rows).await
}

async fn read(fixture: &LocalCaptureFixture) -> Result<CompletedSnapshot> {
    let outbox = fixture.outbox.as_ref().unwrap();
    let attempt = outbox.attempt_receipt(&fixture.manifest.capture, None).await?;
    outbox
        .delivery()
        .completed_snapshot_for_connection(
            "local-evidence",
            &attempt,
            fixture.manifest.description.as_ref().unwrap().observation.snapshot().unwrap().dataset,
            CompletedCaptureBudget::default(),
            &CancellationToken::new(),
        )
        .await
}

#[tokio::test]
async fn replaying_verified_schedulers_asks_only_the_engine_that_declared_the_read() {
    use crate::capture_fixtures::instance_resources::schedulers::{
        SchedulerCase, instance_resource_scheduler_evidence,
    };
    use culprit_core::local_capture_analysis::{MssqlCaptureAnalysis, MssqlSnapshotReport};
    use culprit_core::{LocalCaptureAnalysisKind, LocalSnapshotReport};
    use culprit_model::lookup_observer::observe_policy;

    let (source, rows) = instance_resource_scheduler_evidence(SchedulerCase::Exact);
    let roster = culprit_portable_roster::builtin_roster();
    let owner = roster.require(&source.target.engine()).unwrap();
    let fixture = LocalCaptureFixture::snapshot(source, rows).await;
    let verified = read(&fixture).await.unwrap().into_operational_read().unwrap();
    let kind = LocalCaptureAnalysisKind::Mssql(MssqlCaptureAnalysis::InstanceResources);
    let (result, _, native, _) = observe_policy(|| {
        culprit_core::retained_synthesis::operational_reports::explain_in(kind, &verified, owner, &roster)
    });
    let LocalSnapshotReport::Mssql(MssqlSnapshotReport::InstanceResources(report)) = result.unwrap() else {
        panic!("expected a SQL Server instance report");
    };
    assert_eq!(report.schedulers.unwrap().native_rows, Some(2));
    assert_eq!(native, 0, "the declared read brings its report, so nobody looks for an engine by its ID");
}

#[tokio::test]
async fn operational_conversion_keeps_all_original_rows_shared_scope_clocks_and_compact_positions() {
    let fixture = original().await;
    assert_eq!(fixture.manifest.status, CollectionStatus::Complete);
    let original = read(&fixture).await.unwrap();
    assert_eq!(original.connection(), "local-evidence");
    assert_eq!(original.collected_from(), fixture.manifest.started_at);
    assert_eq!(Some(original.collected_until()), fixture.manifest.finished_at.as_deref());
    assert_eq!(original.bytes_read(), fixture.original_bytes());
    assert_eq!(original.row_ordinals(), [0, 1, 2]);
    let references = (0..original.records().len()).map(|index| original.reference(index).unwrap()).collect::<Vec<_>>();
    let expected_rows = original.records().iter().map(|row| row.record.clone()).collect::<Vec<_>>();
    let expected_capture = original.capture().clone();
    let retained = original.into_operational_read().unwrap().into_read();
    assert!(retained.is_valid());
    assert!(retained.read_complete);
    assert_eq!(retained.origin.capture, expected_capture);
    assert_eq!(retained.description, fixture.manifest.description.clone().unwrap());
    assert_eq!(retained.context().unwrap(), retained.description.snapshot_read_context().unwrap());
    assert!(matches!(retained.description.target, CollectionTarget::Shared(_)));
    assert_eq!(retained.observations.len(), 3, "unrelated source rows remain part of the original capture");
    assert_eq!(
        serde_json::to_value(
            retained.observations.iter().cloned().map(TelemetryRecord::Operational).collect::<Vec<_>>()
        )
        .unwrap(),
        serde_json::to_value(expected_rows).unwrap()
    );
    assert_eq!(retained.captured_references().unwrap(), references);
    assert_eq!(retained.source_coverage(culprit_mssql::read_sources::resources::MEMORY_CLERKS.id).unwrap().records, 2);
    let unrelated = retained.source_coverage("independent-native-counters").unwrap();
    assert_eq!(unrelated.records, 1);
    assert_eq!(unrelated.state, SourceState::Collected);
    assert_eq!(
        serde_json::from_slice::<CapturedOperationalRead>(&serde_json::to_vec(&retained).unwrap()).unwrap(),
        retained
    );
}

#[tokio::test]
async fn partial_native_visibility_and_unavailable_sources_survive_a_complete_original_body() {
    for case in [MemoryClerkCase::NativePartial, MemoryClerkCase::Denied] {
        let (source, rows) = memory_clerk_evidence(case);
        let coverage = source.observation.snapshot().unwrap().sources.clone();
        let fixture = LocalCaptureFixture::snapshot(source, rows).await;
        let original = read(&fixture).await.unwrap();
        let retained = original.into_operational_read().unwrap().into_read();
        assert!(retained.read_complete);
        assert_eq!(retained.description.observation.snapshot().unwrap().sources, coverage);
        assert_eq!(retained.observations.len(), if case == MemoryClerkCase::Denied { 1 } else { 3 });
    }
}

#[tokio::test]
async fn connection_and_dataset_authority_are_checked_inside_the_same_original_reader() {
    let fixture = original().await;
    let outbox = fixture.outbox.as_ref().unwrap();
    let attempt = outbox.attempt_receipt(&fixture.manifest.capture, None).await.unwrap();
    let delivery = outbox.delivery();
    let error = delivery
        .completed_snapshot_for_connection(
            "foreign-connection",
            &attempt,
            SnapshotDataset::Operational,
            CompletedCaptureBudget::default(),
            &CancellationToken::new(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)));
    let operation = OperationGuard::new(Duration::from_secs(5)).unwrap();
    let error = delivery
        .with_completed_snapshot::<()>(
            CompletedCaptureLookup {
                connection_id: "local-evidence",
                observation_id: &fixture.manifest.capture.observation_id,
            },
            SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime)),
            CompletedCaptureBudget::default(),
            operation.handle(),
            (),
            |_| panic!("an unsupported header cannot reach projection"),
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::UnsupportedSchema)));
    assert_eq!(outbox.status(1, None).await.unwrap().entries[0].state, OutboxCaptureState::Ready);
    assert!(read(&fixture).await.unwrap().into_cached_runtime_read().is_err());
}

#[tokio::test]
async fn conversion_cannot_repair_a_changed_scope_source_or_original_position() {
    let fixture = original().await;
    let mut wrong_scope = read(&fixture).await.unwrap();
    let CollectionTarget::Shared(resource) = &mut wrong_scope.source.target else { panic!() };
    resource.native.id = "different-original-instance".into();
    assert!(wrong_scope.into_operational_read().is_err());

    let mut wrong_source = read(&fixture).await.unwrap();
    wrong_source.source.source = "different-original-source".into();
    assert!(wrong_source.into_operational_read().is_err());

    let mut repeated = read(&fixture).await.unwrap();
    repeated.row_ordinals[1] = repeated.row_ordinals[0];
    assert!(repeated.into_operational_read().is_err());

    let mut outside = read(&fixture).await.unwrap();
    outside.row_ordinals[1] = outside.source.observation.snapshot().unwrap().records;
    assert!(outside.into_operational_read().is_err());
}

#[tokio::test]
async fn operational_lookup_honors_cancellation_and_deadline_before_projecting_provisional_rows() {
    let fixture = original().await;
    let outbox = fixture.outbox.as_ref().unwrap();
    let locked = outbox.files.acquire().await;
    let guard = OperationGuard::new(Duration::from_secs(5)).unwrap();
    let operation = guard.handle();
    drop(guard);
    let error = outbox
        .delivery()
        .with_completed_snapshot::<()>(
            CompletedCaptureLookup {
                connection_id: "local-evidence",
                observation_id: &fixture.manifest.capture.observation_id,
            },
            SnapshotDataset::Operational,
            CompletedCaptureBudget::default(),
            operation,
            (),
            |_| panic!("cancelled input is never projected"),
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));

    tokio::time::pause();
    let guard = OperationGuard::new(Duration::from_secs(5)).unwrap();
    let delivery = outbox.delivery();
    let id = fixture.manifest.capture.observation_id.clone();
    let operation = guard.handle();
    let reading = tokio::spawn(async move {
        delivery
            .with_completed_snapshot::<()>(
                CompletedCaptureLookup { connection_id: "local-evidence", observation_id: &id },
                SnapshotDataset::Operational,
                CompletedCaptureBudget { timeout: Duration::from_millis(1), ..Default::default() },
                operation,
                (),
                |_| panic!("expired input is never projected"),
            )
            .await
    });
    tokio::task::yield_now().await;
    tokio::time::advance(Duration::from_millis(2)).await;
    assert_eq!(
        reading.await.unwrap().unwrap_err().detail,
        Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut))
    );
    drop(locked);
    assert!(read(&fixture).await.unwrap().into_operational_read().unwrap().as_read().is_valid());
}

#[tokio::test]
async fn cancellation_after_verification_cannot_publish_a_finished_operational_projection() {
    let fixture = original().await;
    let guard = OperationGuard::new(Duration::from_secs(5)).unwrap();
    let operation = guard.handle();
    let error = fixture
        .outbox
        .as_ref()
        .unwrap()
        .delivery()
        .with_completed_snapshot(
            CompletedCaptureLookup {
                connection_id: "local-evidence",
                observation_id: &fixture.manifest.capture.observation_id,
            },
            SnapshotDataset::Operational,
            CompletedCaptureBudget::default(),
            operation,
            (),
            move |original| {
                assert!(original.into_operational_read()?.as_read().is_valid());
                drop(guard);
                Ok(())
            },
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));
    assert!(read(&fixture).await.unwrap().into_operational_read().unwrap().as_read().is_valid());
}

#[tokio::test]
async fn snapshot_lookup_accepts_only_explicit_unique_same_layout_datasets_and_authenticates_the_original_once() {
    use crate::capture_fixtures::performance_counters::database::DatabasePerformanceCounterCase;
    use crate::capture_fixtures::performance_counters::database::database_performance_counter_evidence;
    let (source, rows) = database_performance_counter_evidence(DatabasePerformanceCounterCase::Exact);
    let fixture = LocalCaptureFixture::snapshot(source, rows).await;
    for datasets in [
        vec![],
        vec![SnapshotDataset::Operational, SnapshotDataset::Operational],
        vec![SnapshotDataset::Operational, SnapshotDataset::Settings],
        vec![SnapshotDataset::Operational],
    ] {
        let guard = OperationGuard::new(Duration::from_secs(5)).unwrap();
        let result = fixture
            .outbox
            .as_ref()
            .unwrap()
            .delivery()
            .with_completed_snapshots(
                CompletedCaptureLookup {
                    connection_id: "local-evidence",
                    observation_id: &fixture.manifest.capture.observation_id,
                },
                &datasets,
                CompletedCaptureBudget::default(),
                guard.handle(),
                (),
                |_| Ok(()),
            )
            .await;
        assert!(result.is_err(), "{datasets:?}");
    }
    let guard = OperationGuard::new(Duration::from_secs(5)).unwrap();
    let read = fixture
        .outbox
        .as_ref()
        .unwrap()
        .delivery()
        .with_completed_snapshots(
            CompletedCaptureLookup {
                connection_id: "local-evidence",
                observation_id: &fixture.manifest.capture.observation_id,
            },
            &[
                SnapshotDataset::Operational,
                SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters)),
            ],
            CompletedCaptureBudget::default(),
            guard.handle(),
            (),
            |original| original.into_operational_read(),
        )
        .await
        .unwrap();
    let read = read.as_read();
    assert_eq!(&read.description, fixture.manifest.description.as_ref().unwrap());
    assert_eq!(read.observations.len(), 1);
    assert!(read.is_valid());
}

#[tokio::test]
async fn delayed_saved_reader_admission_keeps_the_original_absolute_worker_cutoff() {
    let fixture = original().await;
    let outbox = fixture.outbox.as_ref().unwrap();
    let attempt = outbox.attempt_receipt(&fixture.manifest.capture, None).await.unwrap();
    tokio::time::pause();
    let cutoff = tokio::time::Instant::now() + Duration::from_secs(5);
    tokio::time::advance(Duration::from_secs(2)).await;
    let read = CompletedCaptureRead::snapshot(
        attempt.clone(),
        SnapshotDataset::Operational,
        CompletedCaptureBudget { timeout: Duration::from_secs(5), ..Default::default() },
        CancellationToken::new(),
    )
    .unwrap()
    .until(cutoff)
    .unwrap();
    assert!(matches!(&read.control, ReadControl::Collection { deadline, .. } if *deadline == cutoff));
    assert_eq!(cutoff.saturating_duration_since(tokio::time::Instant::now()), Duration::from_secs(3));
    tokio::time::advance(Duration::from_secs(3)).await;
    assert_eq!(
        read.control.check().unwrap_err().detail,
        Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut))
    );
    let error = outbox
        .delivery()
        .completed_snapshot_for_route_until(
            fixture_capture_route("local-evidence"),
            &attempt,
            SnapshotDataset::Operational,
            CompletedCaptureBudget::default(),
            &CancellationToken::new(),
            cutoff,
        )
        .await
        .unwrap_err();
    assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut)));
}
#[tokio::test]
async fn an_absolute_cutoff_never_extends_tighter_input_limits_or_heals_cancellation() {
    let fixture = original().await;
    let attempt = fixture.outbox.as_ref().unwrap().attempt_receipt(&fixture.manifest.capture, None).await.unwrap();
    tokio::time::pause();
    let input_cutoff = tokio::time::Instant::now() + Duration::from_secs(1);
    let read = CompletedCaptureRead::snapshot(
        attempt.clone(),
        SnapshotDataset::Operational,
        CompletedCaptureBudget { timeout: Duration::from_secs(1), ..Default::default() },
        CancellationToken::new(),
    )
    .unwrap()
    .until(tokio::time::Instant::now() + Duration::from_secs(5))
    .unwrap();
    assert!(matches!(&read.control, ReadControl::Collection { deadline, .. } if *deadline == input_cutoff));
    let cancellation = CancellationToken::new();
    let read = CompletedCaptureRead::snapshot(
        attempt,
        SnapshotDataset::Operational,
        CompletedCaptureBudget::default(),
        cancellation.clone(),
    )
    .unwrap();
    cancellation.cancel();
    assert!(matches!(
        read.until(tokio::time::Instant::now() + Duration::from_secs(10)).err().unwrap().detail,
        Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled))
    ));
}

async fn read_at_route(
    fixture: &LocalCaptureFixture,
    route: crate::collector::outbox::CaptureRoute<'_>,
    attempt: &DiagnosticAttemptReceipt,
    budget: CompletedCaptureBudget,
    cancellation: &CancellationToken,
) -> Result<(DiagnosticCaptureRef, u64)> {
    let delivery = fixture.outbox.as_ref().unwrap().delivery();
    let deadline = tokio::time::Instant::now() + budget.timeout;
    let source = fixture.manifest.description.as_ref().unwrap();
    if let Some(snapshot) = source.observation.snapshot() {
        let read = delivery
            .completed_snapshot_for_route_until(route, attempt, snapshot.dataset, budget, cancellation, deadline)
            .await?;
        Ok((read.capture().clone(), read.bytes_read()))
    } else {
        let read =
            delivery.completed_resource_samples_for_route_until(route, attempt, budget, cancellation, deadline).await?;
        let bytes = read.bytes_read();
        let samples = read.into_managed_instance_read()?;
        assert!(samples.is_valid());
        Ok((samples.origin.capture, bytes))
    }
}

#[tokio::test]
async fn scoped_attempts_require_both_saved_generation_and_original_seal_for_snapshots_and_samples() {
    use crate::capture_fixtures::managed_instance_resources::{
        ManagedInstanceResourceCase, managed_instance_resource_case,
    };
    let (source, rows) = managed_instance_resource_case(ManagedInstanceResourceCase::Complete);
    let samples = LocalCaptureFixture::with_shutdown(source, rows, SourceShutdown::Quiescent).await;
    for fixture in [original().await, samples] {
        let outbox = fixture.outbox.as_ref().unwrap();
        let attempt = outbox.attempt_receipt(&fixture.manifest.capture, None).await.unwrap();
        let budget = CompletedCaptureBudget { max_bytes: fixture.original_bytes(), ..Default::default() };
        let cancellation = CancellationToken::new();
        let route = fixture_capture_route("local-evidence");
        let later = crate::collector::outbox::CaptureRoute {
            generation: "185da8315d3f53df590a4175edb59a52-0000000000000002",
            ..route
        };
        for foreign in [later, fixture_capture_route("other-owner")] {
            let error = read_at_route(&fixture, foreign, &attempt, budget, &cancellation).await.unwrap_err();
            assert_eq!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::MissingCapture)));
        }
        let mut substituted = attempt.clone();
        substituted.manifest_sha256 = Some(digest(b"another manifest").into());
        let error = read_at_route(&fixture, route, &substituted, budget, &cancellation).await.unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Conflict)));
        let insufficient = CompletedCaptureBudget { max_bytes: budget.max_bytes - 1, ..budget };
        let error = read_at_route(&fixture, route, &attempt, insufficient, &cancellation).await.unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::Delivery(DeliveryProblem::Capacity)));
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let error = read_at_route(&fixture, route, &attempt, budget, &cancelled).await.unwrap_err();
        assert_eq!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled)));
        let (receipt, bytes) = read_at_route(&fixture, route, &attempt, budget, &cancellation).await.unwrap();
        assert_eq!(bytes, fixture.original_bytes());
        assert_eq!(receipt.capture, attempt.capture);
        assert_eq!(Some(receipt.manifest_sha256), attempt.manifest_sha256);
    }
}
