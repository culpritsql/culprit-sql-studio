//! A queued directory read is woken only after the previous real filesystem owner has been released.

use super::*;
use crate::capture_fixtures::hyperscale_log_components::hyperscale_log_component_evidence_cases;
use crate::capture_fixtures::memory_clerks::MemoryClerkCase;
use crate::capture_fixtures::memory_clerks::memory_clerk_evidence;
use culprit_model::{
    error::ErrorDetail,
    error_detail::{CollectionStop, DeliveryProblem, OutboxProblem},
    limits::OperationGuard,
};
use culprit_protocol::SourceShutdown;
use std::{
    future::Future,
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    task::{Context, Poll, Wake, Waker},
};
use tokio::sync::Notify;

// The production budget still bounds storage work. The test synchronizes its ordering on events.
const FIXTURE_READ_BUDGET: Duration = Duration::from_secs(300);
const FIXTURE_WATCHDOG: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Exit {
    Success,
    ProjectionError,
    PostcheckCancellation,
    Panic,
    CallerDrop,
}

/// The waiting operation's waker parks permit release. The test can examine the actual directory lock at that
/// exact boundary, rather than race the next async resume or accept a mutex-only ownership check.
struct PermitRelease {
    arrived: Notify,
    release: Mutex<mpsc::Receiver<()>>,
    seen: AtomicBool,
    passed_release: AtomicBool,
    settled: Notify,
    watchdog: std::time::Duration,
}
impl PermitRelease {
    fn new(release: mpsc::Receiver<()>, watchdog: std::time::Duration) -> Self {
        Self {
            arrived: Notify::new(),
            release: Mutex::new(release),
            seen: AtomicBool::new(false),
            passed_release: AtomicBool::new(false),
            settled: Notify::new(),
            watchdog,
        }
    }

    fn assert_explicit_release(&self) {
        assert!(self.passed_release.load(Ordering::Acquire), "the permit waker timed out before explicit release");
    }
}
impl Wake for PermitRelease {
    fn wake(self: Arc<Self>) {
        if !self.seen.swap(true, Ordering::SeqCst) {
            self.arrived.notify_one();
            // Never panic from a waker invoked during another worker's unwind.
            if let Ok(release) = self.release.lock() {
                self.passed_release.store(release.recv_timeout(self.watchdog).is_ok(), Ordering::Release);
            }
            self.settled.notify_one();
        }
    }
}

#[test]
#[should_panic(expected = "the permit waker timed out before explicit release")]
fn a_late_message_cannot_satisfy_an_expired_permit_waker() {
    let (release, received) = mpsc::sync_channel(1);
    let probe = Arc::new(PermitRelease::new(received, std::time::Duration::ZERO));
    probe.clone().wake();
    release.send(()).unwrap();
    probe.assert_explicit_release();
}

pub(super) async fn fixture(analysis: LocalCaptureAnalysisKind) -> LocalCaptureFixture {
    if matches!(analysis.read_plan(), LocalCaptureReadPlan::IncidentHistory) {
        let fixture = LocalCaptureFixture::diagnostic_history(false).await;
        assert!(matches!(
            fixture.manifest.description.as_ref().unwrap().observation,
            SourceObservation::Diagnostics(_)
        ));
        return fixture;
    }
    match analysis {
        LocalCaptureAnalysisKind::SessionCensus => {
            let (source, rows) = crate::capture_fixtures::session_census::session_census_evidence(
                crate::capture_fixtures::session_census::SessionCensusCase::Mars,
            );
            LocalCaptureFixture::activity(source, rows).await
        }
        LocalCaptureAnalysisKind::Blocking => {
            let (source, rows) = crate::capture_fixtures::blocking::blocking_evidence(
                crate::capture_fixtures::blocking::BlockingCase::Matched,
            );
            LocalCaptureFixture::activity(source, rows).await
        }
        LocalCaptureAnalysisKind::RuntimeFragments => {
            let (source, records) = crate::capture_fixtures::queries::query_runtime_fragment_evidence(true);
            LocalCaptureFixture::query_history(source, records).await
        }
        LocalCaptureAnalysisKind::QueryWaitFragments => {
            let (source, records) = crate::capture_fixtures::queries::query_wait_fragment_evidence();
            LocalCaptureFixture::query_history(source, records).await
        }
        LocalCaptureAnalysisKind::SourceOverhead
        | LocalCaptureAnalysisKind::Mssql(
            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::PageServerReads,
        ) => {
            let case = page_server_read_evidence_cases().remove(0);
            LocalCaptureFixture::query_history(case.source, case.records).await
        }
        LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
            culprit_mssql_portable::capture::LabelledSection::HyperscaleLogComponents,
        )) => {
            let (source, rows) = hyperscale_log_component_evidence_cases().remove(0);
            LocalCaptureFixture::snapshot(source, rows).await
        }
        LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
            culprit_mssql_portable::capture::LabelledSection::MemoryClerks,
        )) => {
            let (source, rows) = memory_clerk_evidence(MemoryClerkCase::SharedInstance);
            LocalCaptureFixture::snapshot(source, rows).await
        }
        LocalCaptureAnalysisKind::Mssql(
            culprit_core::local_capture_analysis::MssqlCaptureAnalysis::ManagedInstanceResources,
        ) => {
            let (source, rows) = crate::capture_fixtures::managed_instance_resources::managed_instance_resource_case(
                crate::capture_fixtures::managed_instance_resources::ManagedInstanceResourceCase::Complete,
            );
            LocalCaptureFixture::with_shutdown(source, rows, SourceShutdown::Quiescent).await
        }
        LocalCaptureAnalysisKind::Mssql(culprit_core::local_capture_analysis::MssqlCaptureAnalysis::Section(
            culprit_mssql_portable::capture::LabelledSection::PoolSettings,
        )) => {
            let (source, rows) = crate::capture_fixtures::pool_settings::pool_settings_evidence(
                crate::capture_fixtures::pool_settings::PoolSettingsCase::Exact,
            );
            LocalCaptureFixture::snapshot(source, rows).await
        }
        LocalCaptureAnalysisKind::Replication => {
            let (source, rows) = crate::capture_fixtures::replication::replication_evidence(
                crate::capture_fixtures::replication::ReplicationCase::MssqlHyperscale,
            );
            LocalCaptureFixture::snapshot(source, rows).await
        }
        other => {
            let (source, rows) = super::snapshots::originals(other);
            LocalCaptureFixture::snapshot(source, rows).await
        }
    }
}

async fn assert_settlement(analysis: LocalCaptureAnalysisKind, exit: Exit) {
    let mut fixture = fixture(analysis).await;
    drop(fixture.outbox.take());
    let projection_return = Arc::new(Notify::new());
    let (release_projection, projection_released) = mpsc::sync_channel(1);
    let projection_released = Mutex::new(projection_released);
    let used = AtomicBool::new(false);
    let arrived = projection_return.clone();
    let budget = CompletedCaptureBudget { timeout: FIXTURE_READ_BUDGET, ..CompletedCaptureBudget::default() };
    let mut reader = OutboxCaptureReader::directory(
        fixture.directory.clone(),
        budget,
        std::sync::Arc::new(culprit_portable_roster::builtin_roster()),
    )
    .unwrap();
    reader.projection_boundary = Some(Arc::new(move || {
        if used.swap(true, Ordering::SeqCst) {
            return Ok(());
        }
        arrived.notify_one();
        projection_released
            .lock()
            .map_err(|_| DeliveryProblem::Storage.error())?
            .recv_timeout(FIXTURE_WATCHDOG)
            .map_err(|_| DeliveryProblem::Storage.error())?;
        match exit {
            Exit::ProjectionError => Err(DeliveryProblem::Conflict.error()),
            Exit::Panic => panic!("controlled original projection panic"),
            _ => Ok(()),
        }
    }));
    let reader = Arc::new(reader);
    let mut guard = Some(OperationGuard::new(reader.timeout()).unwrap());
    let operation = guard.as_ref().unwrap().handle();
    let first_reader = reader.clone();
    let id = fixture.manifest.capture.observation_id.clone();
    let mut first = Some(tokio::spawn(async move {
        first_reader
            .analyze(LocalCaptureRequest {
                route: Some(fixture_route("local-evidence")),
                connection: "local-evidence",
                observation_id: &id,
                analysis,
                operation,
            })
            .await
    }));
    tokio::select! {
        _ = projection_return.notified() => {}
        result = first.as_mut().unwrap() => panic!("{analysis:?}/{exit:?} settled before the ownership boundary: {result:?}"),
        _ = tokio::time::sleep(FIXTURE_WATCHDOG) => panic!("{analysis:?}/{exit:?} never reached the projection boundary"),
    }
    assert_eq!(reader.readers.available_permits(), 0);

    let (release_waiter, waiter_released) = mpsc::sync_channel(1);
    let release = Arc::new(PermitRelease::new(waiter_released, FIXTURE_WATCHDOG));
    let waker = Waker::from(release.clone());
    let second_guard = OperationGuard::new(reader.timeout()).unwrap();
    let mut queued = reader.analyze(LocalCaptureRequest {
        route: Some(fixture_route("local-evidence")),
        connection: "local-evidence",
        observation_id: &fixture.manifest.capture.observation_id,
        analysis,
        operation: second_guard.handle(),
    });
    assert!(matches!(Future::poll(queued.as_mut(), &mut Context::from_waker(&waker)), Poll::Pending));
    match exit {
        Exit::PostcheckCancellation => drop(guard.take()),
        Exit::CallerDrop => {
            first.as_ref().unwrap().abort();
            drop(guard.take());
            assert!(
                tokio::time::timeout(FIXTURE_WATCHDOG, first.take().unwrap())
                    .await
                    .unwrap()
                    .unwrap_err()
                    .is_cancelled()
            );
        }
        _ => {}
    }
    assert_eq!(reader.readers.available_permits(), 0, "the unsettled callback still retains the gate");
    release_projection.send(()).unwrap();
    tokio::time::timeout(FIXTURE_WATCHDOG, release.arrived.notified())
        .await
        .expect("the settled reader never released its permit");

    // This is the same exclusive directory acquisition the queued production reader performs next. The old
    // closure-local permit woke it while the preceding worker/async Outbox still held this exact owner.lock.
    let reopened = Outbox::open(crate::capture_fixture_roster(), &fixture.directory);
    let unlocked = reopened.is_ok();
    drop(reopened);
    release_waiter.send(()).expect("the permit waker did not survive the ownership check");
    tokio::time::timeout(FIXTURE_WATCHDOG, release.settled.notified()).await.expect("the permit waker never settled");
    release.assert_explicit_release();
    assert!(unlocked, "{analysis:?}/{exit:?}: a queued directory action was woken before filesystem ownership ended");

    if let Some(first) = first {
        let result = tokio::time::timeout(FIXTURE_WATCHDOG, first).await.expect("the first reader did not settle");
        match exit {
            Exit::Success => assert_eq!(result.unwrap().unwrap().kind(), analysis),
            Exit::ProjectionError => {
                assert_eq!(result.unwrap().unwrap_err().detail, Some(ErrorDetail::Delivery(DeliveryProblem::Conflict)));
            }
            Exit::PostcheckCancellation => {
                assert_eq!(
                    result.unwrap().unwrap_err().detail,
                    Some(ErrorDetail::CollectionStopped(CollectionStop::Cancelled))
                );
            }
            Exit::Panic => {
                assert_eq!(result.unwrap().unwrap_err().detail, Some(ErrorDetail::Outbox(OutboxProblem::Storage)));
            }
            Exit::CallerDrop => {
                unreachable!("caller drop was joined while the worker still held the barrier")
            }
        }
    }
    let result = tokio::time::timeout(FIXTURE_WATCHDOG, queued).await.expect("the next reader did not settle");
    assert_eq!(result.unwrap().kind(), analysis, "the waiting action uses the same reader without Locked");
    assert_eq!(reader.readers.available_permits(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn directory_gate_spans_projection_postcheck_worker_and_async_owner_settlement_for_every_analysis() {
    for analysis in LocalCaptureAnalysisKind::all() {
        for exit in [Exit::Success, Exit::ProjectionError, Exit::PostcheckCancellation, Exit::Panic, Exit::CallerDrop] {
            assert_settlement(analysis, exit).await;
        }
    }
}
