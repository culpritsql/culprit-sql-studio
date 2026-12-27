use super::*;
use crate::collector::capture::SOURCE_ADMISSION_START_WINDOW;
use crate::collector::fleet::FleetCaptureOutcome;
use crate::collector::{fleet::UnsettledReads, outbox::UnsettledCapture};
use culprit_model::{CaptureIdentity, error_detail::CollectionStop};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, EXPORT_FORMAT_VERSION, ReferenceCoverage, SourceWorkState,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
};
use std::sync::atomic::AtomicU32;
use tokio_util::sync::CancellationToken;

struct Backend {
    source_work: SourceWorkState,
    response: std::result::Result<(CollectionStatus, u32), CollectionStop>,
    calls: AtomicU32,
}
#[async_trait::async_trait]
impl FleetBackend<BuiltinCaptureFiles> for Backend {
    fn saved_connection(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    async fn check_lost_read(&self, _: &str) -> culprit_protocol::lost_read::ReadEnd {
        culprit_protocol::lost_read::ReadEnd::Ended
    }
    async fn end_lost_read(&self, _: &str, _: &culprit_protocol::lost_read::RecordedSessions) -> bool {
        true
    }
    async fn unsettled_reads(&self, _: &[UnsettledCapture]) -> Result<UnsettledReads> {
        Ok(UnsettledReads::default())
    }
    fn validate_target(&self, _: &str) -> Result<()> {
        Ok(())
    }
    async fn discover(
        &self,
        _: &str,
        request: &IntervalDiscoveryRequest,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        let window = admission.start.admit(&request.budget).await.map_err(FleetMetadataFailure::not_started)?;
        window.check_start().map_err(FleetMetadataFailure::not_started)?;
        self.calls.fetch_add(1, Ordering::SeqCst);
        Err(FleetMetadataFailure {
            error: culprit_model::Error::new(culprit_model::ErrorCode::PermissionDenied, String::new()),
            source_work: Some(self.source_work),
        })
    }
    async fn capture(
        &self,
        _: &str,
        request: CollectionRequest,
        _: &mut Outbox,
        _: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let window = admission.start.admit(&request.budget).await;
        if let Err(error) = window.and_then(|window| window.check_start()) {
            let source_work = SourceWorkState::NotStarted;
            return FleetCaptureOutcome { result: Err(error), diagnostic: None, source_work, attempt: None };
        }
        self.calls.fetch_add(1, Ordering::SeqCst);
        let result = self
            .response
            .clone()
            .map(|(status, source_queries)| CollectionManifest {
                investigation: None,
                format_version: EXPORT_FORMAT_VERSION,
                capture: CaptureIdentity { observation_id: "admission-fixture".into(), revision: None },
                started_at: "2020-01-01T12:00:00Z".into(),
                finished_at: Some("2020-01-01T12:00:01Z".into()),
                request,
                description: None,
                status,
                source_queries,
                read_metrics: None,
                stopped_read: None,
                directory_synced: true,
                files: vec![],
                references: ReferenceCoverage::default(),
            })
            .map_err(|stop| stop.error());
        FleetCaptureOutcome { result, diagnostic: None, source_work: self.source_work, attempt: None }
    }
}
fn request() -> CollectionRequest {
    CollectionRequest {
        subject: CollectionSubject::Database,
        selection: CollectionSelection::plain_snapshot(SnapshotDataset::Operational),
        budget: CollectionBudget::default(),
    }
}

#[tokio::test]
async fn only_the_returned_owners_closure_proof_settles_a_failed_capture() {
    let directory = tempfile::tempdir().unwrap();
    let mut outbox = Outbox::create(
        crate::collector::capture::test_capture_admission(),
        &directory.path().join("outbox"),
        Default::default(),
    )
    .unwrap();
    for source_work in
        [SourceWorkState::NotStarted, SourceWorkState::Quiescent, SourceWorkState::Active, SourceWorkState::Unconfirmed]
    {
        let backend = Backend { source_work, response: Err(CollectionStop::Pressure), calls: AtomicU32::new(0) };
        let admitted = AdmittedBackend::new(&backend, Instant::now());
        let error = admitted.capture("source", request(), &mut outbox, &CancellationToken::new()).await.unwrap_err();
        let (expected, stopped) = match source_work {
            SourceWorkState::NotStarted | SourceWorkState::Quiescent => (source_work, CollectionStop::Pressure),
            SourceWorkState::Active | SourceWorkState::Unconfirmed => {
                (SourceWorkState::Unconfirmed, CollectionStop::CancellationUnconfirmed)
            }
        };
        assert_eq!(admitted.source_work(), expected);
        assert_eq!(CollectionStop::from_error(&error), stopped);
        assert!(admitted.capture("source", request(), &mut outbox, &CancellationToken::new()).await.is_err());
        assert_eq!(admitted.source_work(), expected, "a rejected duplicate cannot overwrite native settlement");
        assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn expired_dispatch_has_explicit_never_started_ownership() {
    let directory = tempfile::tempdir().unwrap();
    let mut outbox = Outbox::create(
        crate::collector::capture::test_capture_admission(),
        &directory.path().join("outbox"),
        Default::default(),
    )
    .unwrap();
    let backend = Backend {
        source_work: SourceWorkState::Quiescent,
        response: Err(CollectionStop::Pressure),
        calls: AtomicU32::new(0),
    };
    let admitted = AdmittedBackend::new(&backend, Instant::now());
    tokio::time::advance(SOURCE_ADMISSION_START_WINDOW).await;
    let error = admitted.capture("source", request(), &mut outbox, &CancellationToken::new()).await.unwrap_err();
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::AdmissionExpired);
    assert_eq!(admitted.source_work(), SourceWorkState::NotStarted);
    assert_eq!(backend.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test(start_paused = true)]
async fn metadata_distinguishes_expired_admission_from_a_settled_database_refusal_without_a_route_revision() {
    let backend = Backend {
        source_work: SourceWorkState::Quiescent,
        response: Err(CollectionStop::Pressure),
        calls: AtomicU32::new(0),
    };
    let interval = IntervalDiscoveryRequest {
        from: "2026-11-10T10:00:00Z".into(),
        until: "2026-11-10T12:00:00Z".into(),
        cursor: None,
        limit: 1,
        budget: CollectionBudget::default(),
    };
    let expired = AdmittedBackend::new(&backend, Instant::now());
    tokio::time::advance(SOURCE_ADMISSION_START_WINDOW).await;
    let failure = expired.discover("source", &interval).await.unwrap_err();
    assert_eq!(failure.source_work, Some(SourceWorkState::NotStarted));
    assert_eq!(CollectionStop::from_error(&failure.error), CollectionStop::AdmissionExpired);
    assert_eq!(backend.calls.load(Ordering::SeqCst), 0);

    let admitted = AdmittedBackend::new(&backend, Instant::now());
    let failure = admitted.discover("source", &interval).await.unwrap_err();
    assert!(admitted.used_route_revision().is_none());
    assert_eq!(failure.error.code, culprit_model::ErrorCode::PermissionDenied);
    assert_eq!(failure.source_work, Some(SourceWorkState::Quiescent));
    assert_eq!(backend.calls.load(Ordering::SeqCst), 1);
    assert!(FleetMetadataFailure::from(failure.error).source_work.is_none());
}

#[tokio::test]
async fn unconfirmed_native_evidence_cannot_be_overridden_by_a_claimed_quiet_receipt() {
    let directory = tempfile::tempdir().unwrap();
    let mut outbox = Outbox::create(
        crate::collector::capture::test_capture_admission(),
        &directory.path().join("outbox"),
        Default::default(),
    )
    .unwrap();
    let stop = CollectionStop::CancellationUnconfirmed;
    for response in [Ok((CollectionStatus::Incomplete(stop), 1)), Err(stop)] {
        let backend = Backend { source_work: SourceWorkState::Quiescent, response, calls: AtomicU32::new(0) };
        let admitted = AdmittedBackend::new(&backend, Instant::now());
        let error = admitted.capture("source", request(), &mut outbox, &CancellationToken::new()).await.unwrap_err();
        assert_eq!(CollectionStop::from_error(&error), CollectionStop::CancellationUnconfirmed);
        assert_eq!(admitted.source_work(), SourceWorkState::Unconfirmed);
    }
}

#[tokio::test]
async fn only_consistent_pre_dispatch_stops_release_the_pool() {
    let directory = tempfile::tempdir().unwrap();
    let mut outbox = Outbox::create(
        crate::collector::capture::test_capture_admission(),
        &directory.path().join("outbox"),
        Default::default(),
    )
    .unwrap();
    for stop in [CollectionStop::Cancelled, CollectionStop::TimedOut, CollectionStop::AdmissionExpired] {
        for (status, queries, source_work) in [
            (CollectionStatus::Incomplete(stop), 0, SourceWorkState::NotStarted),
            (CollectionStatus::Incomplete(stop), 0, SourceWorkState::Quiescent),
            (CollectionStatus::Incomplete(stop), 1, SourceWorkState::NotStarted),
            (CollectionStatus::Complete, 0, SourceWorkState::NotStarted),
        ] {
            let backend = Backend { source_work, response: Ok((status.clone(), queries)), calls: AtomicU32::new(0) };
            let admitted = AdmittedBackend::new(&backend, Instant::now());
            let capture = admitted.capture("source", request(), &mut outbox, &CancellationToken::new()).await;
            if queries > 0 || status == CollectionStatus::Complete {
                assert_eq!(CollectionStop::from_error(&capture.unwrap_err()), CollectionStop::CancellationUnconfirmed);
                assert_eq!(admitted.source_work(), SourceWorkState::Unconfirmed);
                continue;
            }
            assert_eq!(capture.unwrap().manifest.status, status);
            assert_eq!(admitted.source_work(), source_work);
        }
    }
}
