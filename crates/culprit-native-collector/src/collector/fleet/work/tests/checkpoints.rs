use super::*;
use crate::collector::{fleet::UnsettledReads, outbox::UnsettledCapture};
use crate::collector::{
    fleet::{
        FleetBackend, FleetCaptureOutcome, FleetMetadataResult, FleetSourceAdmission, recorded_gaps, test_support::*,
    },
    outbox::Outbox,
};
use culprit_collector::journal_open::SCHEDULE_JOURNAL_FILENAME;
use culprit_model::{error::SourceRefusal, plan::digest};
use culprit_protocol::{
    FleetGapReason,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
};

#[tokio::test]
async fn a_complete_artifact_with_a_short_tail_pins_the_target_but_cannot_complete_the_window() {
    let root = tempfile::tempdir().unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let [_, job] = subject_jobs(&database_and_pool_inventory());
    let (request, _) = windows::request(&job.schedule, &job.subject, &Checkpoint::default(), now()).unwrap();
    let backend = Backend::new();
    *backend.resource_bounds.lock().unwrap() = Some(("2026-11-10T11:30:00Z".into(), "2026-11-10T11:58:50Z".into()));
    let mut capture = admitted(&backend)
        .capture(&job.connection, request.clone(), &mut outbox, &CancellationToken::new())
        .await
        .unwrap();
    let pending = || Checkpoint { pending: Some(request.clone()), ..Default::default() };
    let progress = pending().after_capture(&job, &capture, now()).unwrap();
    assert_eq!(capture.manifest.status, CollectionStatus::Complete);
    assert_eq!(progress.next.pending.as_ref(), Some(&request));
    assert_eq!(progress.next.target.as_ref(), capture.manifest.description.as_ref().map(|source| &source.target));
    assert!(progress.next.last_until.is_none());
    assert!(progress.durable_gaps.is_empty());
    assert!(matches!(progress.on_complete(), Outcome::ReadFailed));

    capture.manifest.description.as_mut().unwrap().target = pool("another-pool");
    let Err(Refusal::Capture(error)) = pending().after_capture(&job, &capture, now()) else {
        panic!("a foreign pool must fail response admission");
    };
    assert_eq!(CollectionStop::from_error(&error), CollectionStop::InvalidPage);
    // The answer to another request doesn't tell where this connection leads, whatever it names.
    capture.manifest.request.budget.total_timeout_ms += 1;
    for checkpoint in [progress.next, pending()] {
        let Err(Refusal::Capture(error)) = checkpoint.after_capture(&job, &capture, now()) else {
            panic!("a changed request cannot be retried as an accepted capture");
        };
        assert_eq!(error.diagnostic().unwrap().locator_in_test(), Some("fleet.capture.manifest_matches_request"));
    }
}

/// The server was too busy, or it doesn't have what the read asks for. So the window that was asked for is as open as
/// before, and the time since then belongs to it.
#[tokio::test]
async fn a_window_that_the_server_refused_grows_and_one_that_failed_is_asked_for_again() {
    let root = tempfile::tempdir().unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let [_, mut job] = subject_jobs(&database_and_pool_inventory());
    job.schedule.collection = ScheduledCollection::ResourceHistory { window_seconds: 3_600, overlap_seconds: 0 };
    let read = |checkpoint: &Checkpoint, now| windows::request(&job.schedule, &job.subject, checkpoint, now).unwrap();
    let before = || Checkpoint { last_until: Some("2026-11-10T11:50:00Z".into()), ..Default::default() };
    let (request, _) = read(&before(), now());
    let mut capture = admitted(&Backend::new())
        .capture(&job.connection, request.clone(), &mut outbox, &CancellationToken::new())
        .await
        .unwrap();
    capture.manifest.description = None;
    let lost = TelemetryRange::TimeWindow { from: "2026-11-10T11:00:00Z".into(), until: "2026-11-10T11:50:00Z".into() };
    let later = now() + chrono::TimeDelta::minutes(30);
    let (from, until) = history_window(&request);
    let not_offered = SourceRefusal::NOT_OFFERED.into_error();
    let not_set_up = culprit_model::catalog_key!("collection.read_refused.not_set_up");
    let not_set_up = SourceRefusal::not_set_up("tools.read", not_set_up).into_error();
    for (stop, error) in [
        (CollectionStop::Pressure, None),
        (CollectionStop::PressureUnavailable, None),
        (CollectionStop::SourceUnavailable, Some(&not_offered)),
        (CollectionStop::SourceUnavailable, Some(&not_set_up)),
        (CollectionStop::TimedOut, None),
    ] {
        capture.manifest.status = CollectionStatus::Incomplete(stop);
        capture.diagnostic = error.and_then(|error| error.diagnostic().cloned()).map(Box::new);
        let (pending, pending_gap) = (Some(request.clone()), Some(lost.clone()));
        let asked = Checkpoint { pending, pending_gap, ..before() };
        let progress = asked.after_capture(&job, &capture, now()).unwrap();
        let (next, _) = read(&progress.next, later);
        let (next_from, next_until) = history_window(&next);
        assert_eq!(next_from, from, "{stop:?}");
        if stop == CollectionStop::TimedOut {
            assert_eq!((next_until, progress.durable_gaps.len()), (until.clone(), 1));
        } else {
            let grown = parse_time(&next_until).unwrap() - parse_time(&until).unwrap();
            assert_eq!(grown, chrono::TimeDelta::minutes(30), "{stop:?}");
            assert!(progress.durable_gaps.is_empty() && progress.event_gap.is_none(), "it is named once it is read");
        }
    }
}

/// A server has room again once a read that measured its load came to its end.
#[tokio::test]
async fn only_a_complete_read_shows_that_a_load_has_room() {
    use culprit_model::{LimitedResource, MeasuredLoad, MeasurementScope};
    let load = |scope| MeasuredLoad { scope, resource: LimitedResource::Cpu };
    let loads = [load(MeasurementScope::Database), load(MeasurementScope::Server)];
    let root = tempfile::tempdir().unwrap();
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let [_, job] = subject_jobs(&database_and_pool_inventory());
    let (request, _) = windows::request(&job.schedule, &job.subject, &Checkpoint::default(), now()).unwrap();
    let capture = admitted(&Backend::new())
        .capture(&job.connection, request, &mut outbox, &CancellationToken::new())
        .await
        .unwrap();
    let mut manifest = capture.manifest;
    manifest.read_metrics = Some(ReadWorkMetrics {
        connection_work: None,
        active_tasks: 0,
        untracked_tasks: 0,
        measured_loads: culprit_protocol::read_metrics::ReadLoads::passed(loads.to_vec()),
        templates: vec![],
        native_session_work: None,
    });
    let high = culprit_model::error::PressureReading {
        scope: MeasurementScope::Pool,
        resource: Some(LimitedResource::DataReads),
        metric: Some("avg_data_io_percent".into()),
        value: Some(98.0),
        limit: Some(80.0),
        sample_age_seconds: Some(7),
    };
    manifest.started_at = "2026-02-01T10:00:00Z".into();
    manifest.finished_at = Some("2026-02-01T10:00:04Z".into());
    manifest.read_metrics.as_mut().unwrap().measured_loads.high.push(high);
    let load_check = |status, ended| {
        let capture = CaptureResult { manifest: CollectionManifest { status, ..manifest.clone() }, diagnostic: None };
        completed_for((&job).into(), capture, ended, None, Outcome::Complete).unwrap().load_check()
    };
    let complete = load_check(CollectionStatus::Complete, SourceWorkState::Quiescent);
    assert_eq!(complete.passed, loads);
    assert_eq!(complete.high.len(), 1);
    assert_eq!(complete.high[0].sample_age_seconds, Some(11));
    for stop in [CollectionStop::Pressure, CollectionStop::PressureUnavailable] {
        let refused = load_check(CollectionStatus::Incomplete(stop), SourceWorkState::Quiescent);
        assert!(refused.passed.is_empty());
        assert_eq!(refused.high, complete.high);
    }
    for stop in [CollectionStop::TimedOut, CollectionStop::Cancelled, CollectionStop::SourceChanged] {
        assert_eq!(
            load_check(CollectionStatus::Incomplete(stop), SourceWorkState::Quiescent),
            LoadCheck::default(),
            "{stop:?}"
        );
    }
    for unfinished in [SourceWorkState::NotStarted, SourceWorkState::Active, SourceWorkState::Unconfirmed] {
        assert_eq!(load_check(CollectionStatus::Complete, unfinished), LoadCheck::default());
    }
    manifest.finished_at = None;
    assert!(checked_loads(&manifest, SourceWorkState::Quiescent).high.is_empty());
    manifest.read_metrics.as_mut().unwrap().active_tasks = 1;
    assert_eq!(checked_loads(&manifest, SourceWorkState::Quiescent), ReadLoads::default());
    manifest.read_metrics = None;
    let capture = CaptureResult { manifest, diagnostic: None };
    let unmeasured = completed_for((&job).into(), capture, SourceWorkState::Quiescent, None, Outcome::Complete);
    assert_eq!(unmeasured.unwrap().load_check(), LoadCheck::default());
}

fn history_window(request: &CollectionRequest) -> (String, String) {
    match &request.selection {
        CollectionSelection::ResourceHistory { from, until } => (from.clone(), until.clone()),
        other => panic!("no window: {other:?}"),
    }
}

/// Retire the caller as the native owner returns its settled answer. A cancellation
/// cannot manufacture success or undo a successfully observed gap.
struct RetiringSource<'a> {
    source: &'a Backend,
    journal: &'a FleetJournal,
    key: &'a str,
}

#[async_trait::async_trait]
impl FleetBackend<BuiltinCaptureFiles> for RetiringSource<'_> {
    fn saved_connection(&self, _: &str) -> Result<Option<String>> {
        Ok(None)
    }
    async fn check_lost_read(&self, observation_id: &str) -> culprit_protocol::lost_read::ReadEnd {
        self.source.check_lost_read(observation_id).await
    }
    async fn end_lost_read(
        &self,
        observation_id: &str,
        sessions: &culprit_protocol::lost_read::RecordedSessions,
    ) -> bool {
        self.source.end_lost_read(observation_id, sessions).await
    }
    async fn unsettled_reads(&self, captures: &[UnsettledCapture]) -> Result<UnsettledReads> {
        self.source.unsettled_reads(captures).await
    }

    fn validate_target(&self, connection: &str) -> Result<()> {
        self.source.validate_target(connection)
    }

    async fn discover(
        &self,
        _: &str,
        _: &IntervalDiscoveryRequest,
        _: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage> {
        unreachable!("resource windows do not discover query intervals")
    }

    async fn capture(
        &self,
        connection: &str,
        request: CollectionRequest,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<BuiltinCaptureFiles> {
        let pending = self.journal.load(self.key).await.unwrap();
        assert_eq!(pending.pending.as_ref(), Some(&request), "write ahead of native work");
        let settled = self.source.capture(connection, request, outbox, cancellation, admission).await;
        cancellation.cancel();
        settled
    }
}

#[tokio::test]
async fn cancellation_preserves_the_pending_request_and_a_settled_retention_gap_survives_restart() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let inventory = inventory(ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 });
    let job = job(&inventory);
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let source = Backend::new();
    *source.failure.lock().unwrap() = Some(CollectionStop::Cancelled);
    *source.status.lock().unwrap() = CollectionStatus::Incomplete(CollectionStop::RetentionGap);
    *source.resource_bounds.lock().unwrap() = Some(("2026-11-10T11:59:00Z".into(), "2026-11-10T12:00:00Z".into()));
    let retry_at = now() + chrono::TimeDelta::minutes(5);
    let mut run = async |journal: &FleetJournal, at| {
        let retiring = RetiringSource { source: &source, journal, key: &job.key };
        let cancellation = CancellationToken::new();
        let result =
            execute(&admitted(&retiring), journal, &mut CaptureStorage::local(&mut outbox), &job, &cancellation, at)
                .await
                .unwrap();
        assert!(cancellation.is_cancelled());
        result.event
    };
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let cancelled = run(&journal, now()).await;
    assert_eq!(cancelled.status, CollectionStatus::Incomplete(CollectionStop::Cancelled));
    drop(journal);
    let reopened = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let pending = reopened.load(&job.key).await.unwrap();
    assert!(pending.last_until.is_none() && pending.target.is_none());
    assert!(reopened.gaps(None, 10).await.unwrap().gaps.is_empty());
    let request = pending.pending.unwrap();
    let event = run(&reopened, retry_at).await;
    drop(reopened);
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    {
        let requests = source.requests.lock().unwrap();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|sent| sent == &request));
    }
    let CollectionSelection::ResourceHistory { from, until } = request.selection else { unreachable!() };
    let saved = journal.load(&job.key).await.unwrap();
    assert_eq!(saved.last_until.as_ref(), Some(&until));
    assert!(saved.pending.is_none() && saved.pending_gap.is_none());
    let exact = TelemetryRange::TimeWindow { from, until };
    assert_eq!(event.gap.as_ref(), Some(&exact));
    let gaps = journal.gaps(None, 10).await.unwrap().gaps;
    let [gap] = gaps.as_slice() else { panic!("one gap must accompany the new checkpoint") };
    assert_eq!(gap.range, exact.canonical().unwrap());
    assert_eq!(gap.reason, FleetGapReason::NativeRetention);
    assert_eq!(gap.id, digest(&serde_json::to_vec(&(&job.key, &gap.range, gap.reason)).unwrap()));
    assert_eq!(gap.capture, event.capture);
    assert_eq!(gap.recorded_at, retry_at.to_rfc3339());
}

#[tokio::test]
async fn failed_pending_write_prevents_dispatch_and_the_second_gap_rolls_back_with_the_first() {
    let root = tempfile::tempdir().unwrap();
    let state = root.path().join("state");
    let inventory = inventory(ScheduledCollection::ResourceHistory { window_seconds: 300, overlap_seconds: 30 });
    let job = job(&inventory);
    let mut outbox = outbox(&root.path().join("outbox")).await;
    let backend = Backend::new();
    let original = Checkpoint { last_until: Some("2026-10-01T00:00:00Z".into()), ..Default::default() };
    let (request, gap) = windows::request(&job.schedule, &job.subject, &original, now()).unwrap();
    let gap = gap.expect("the first requested window starts after the backfill limit");
    let mut run = async |journal: &FleetJournal, at| {
        execute(
            &admitted(&backend),
            journal,
            &mut CaptureStorage::local(&mut outbox),
            &job,
            &CancellationToken::new(),
            at,
        )
        .await
    };
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    journal.save(&job.key, &original).await.unwrap();
    let faults = rusqlite::Connection::open(state.join(SCHEDULE_JOURNAL_FILENAME)).unwrap();
    faults
        .execute_batch("CREATE TRIGGER reject_pending BEFORE UPDATE ON jobs BEGIN SELECT RAISE(ABORT,'pending'); END;")
        .unwrap();
    assert!(run(&journal, now()).await.is_err());
    assert!(backend.requests.lock().unwrap().is_empty());
    assert!(journal.load(&job.key).await.unwrap().pending.is_none());

    *backend.status.lock().unwrap() = CollectionStatus::Incomplete(CollectionStop::RetentionGap);
    *backend.resource_bounds.lock().unwrap() = Some(("2026-11-10T11:59:00Z".into(), "2026-11-10T12:00:00Z".into()));
    faults
        .execute_batch(
            "DROP TRIGGER reject_pending;
             CREATE TRIGGER reject_gap BEFORE INSERT ON gaps WHEN (SELECT count(*) FROM gaps) = 1
             BEGIN SELECT RAISE(ABORT,'second gap'); END;",
        )
        .unwrap();
    assert!(run(&journal, now()).await.is_err());
    assert_eq!(backend.requests.lock().unwrap().len(), 1);
    faults.execute_batch("DROP TRIGGER reject_gap;").unwrap();
    drop(faults);
    drop(journal);
    let reopened = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let pending = reopened.load(&job.key).await.unwrap();
    assert_eq!(pending.last_until, original.last_until);
    assert!(pending.target.is_none());
    assert_eq!(pending.pending.as_ref(), Some(&request));
    assert_eq!(pending.pending_gap.as_ref(), Some(&gap));
    assert!(reopened.gaps(None, 10).await.unwrap().gaps.is_empty());

    let retried = run(&reopened, now() + chrono::TimeDelta::hours(1)).await.unwrap();
    assert_eq!(backend.requests.lock().unwrap().last(), Some(&request));
    let CollectionSelection::ResourceHistory { from, until } = request.selection else { unreachable!() };
    drop(reopened);
    let journal = FleetJournal::open(&state, &inventory, "one").await.unwrap();
    let saved = journal.load(&job.key).await.unwrap();
    assert!(saved.pending.is_none() && saved.pending_gap.is_none());
    assert_eq!(saved.last_until.as_ref(), Some(&until));
    let TelemetryRange::TimeWindow { from: skipped, .. } = gap.clone() else { unreachable!() };
    let given_up = TelemetryRange::TimeWindow { from: skipped, until: until.clone() };
    assert_eq!(retried.event.gap.as_ref(), Some(&given_up));
    let expired = TelemetryRange::TimeWindow { from, until };
    let gaps = journal.gaps(None, 10).await.unwrap().gaps;
    let [backfill, native] = gaps.as_slice() else { panic!("retry must persist both gaps once") };
    assert_eq!(backfill.reason, FleetGapReason::BackfillLimit);
    assert_eq!(backfill.range, gap.canonical().unwrap());
    assert_eq!(native.reason, FleetGapReason::NativeRetention);
    assert_eq!(native.range, expired.canonical().unwrap());
    assert_ne!(backfill.id, native.id);
    assert!(gaps.iter().all(|saved| saved.capture == retried.event.capture));
    // A command reads them beside the collector that owns the journal, and when none runs.
    let first = recorded_gaps(&state, None, 1).unwrap();
    assert!(first.more && first.gaps == [backfill.clone()]);
    drop(journal);
    let rest = recorded_gaps(&state, Some(&first.cursor), 1).unwrap();
    assert!(!rest.more && rest.gaps == [native.clone()]);
    assert!(recorded_gaps(&root.path().join("elsewhere"), None, 1).is_err());
}
