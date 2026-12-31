use super::super::{Investigations, QueueOwners, RoundTime, RouteBindings};
use super::support::{Harness, too_busy};
use super::unasked::server;
use crate::capture_fixtures::mssql_test_ext::DiagnosticFocusMssqlTestExt;
use crate::collector::delivery::recovery::RecoveryStore;
use crate::collector::diagnostics::DiagnosticPolicies;
use crate::collector::diagnostics::analyze_pending;
use crate::collector::diagnostics::drain_pending;
use crate::collector::diagnostics::set_analysis;
use crate::collector::fleet::admission::AdmittedBackend;
use crate::collector::fleet::admission_state::FocusStatus;
use crate::collector::fleet::admission_state::FocusedJob;
use crate::collector::fleet::journal::FocusedSettlement;
use crate::collector::fleet::journal::FocusedStage;
use crate::collector::fleet::schedule::Job;
use crate::collector::fleet::schedule::Scheduler;
use crate::collector::fleet::schedule::Work;
use crate::collector::fleet::scheduler::{FocusRetry, LoadCheck, Outcome, RefusedBy};
use crate::collector::fleet::storage::CaptureStorage;
use crate::collector::fleet::work;
use crate::collector::fleet::work::WorkResult;
use crate::collector::outbox::DiagnosticInputState;
use crate::collector::outbox::Outbox;
use culprit_core::evidence::NativeRange;
use culprit_core::telemetry::*;
use culprit_model::{
    CaptureIdentity, ErrorCode, coverage::StateSourceCoverage, error::PressureReading, error_detail::CollectionStop,
};
use culprit_mssql::request_work::page_waits::{PageWaitRelation, PageWaitRequestState};
use culprit_protocol::{
    ActivitySnapshotDescription, CollectionStatus, CollectionSubject, DiagnosticAnalysisStatus, DiagnosticLifecycle,
    FleetCollectionEvent, FleetWork, SourceWorkState,
    collector_fleet::{ActivityPolicy, DiagnosticAnalysisIssue},
    read_metrics::ReadCost,
};
use std::{path::Path, sync::atomic::Ordering, time::Duration};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

mod first_follow_up;
mod late_admission;
mod next_wait;
mod provenance;

pub(super) struct Runtime {
    pub(super) fixture: Harness,
    pub(super) investigations: Investigations,
    pub(super) scheduler: Scheduler,
    pub(super) started: Instant,
    /// The polls leave no gap for a follow-up.
    pub(super) crowded: bool,
}
impl Runtime {
    pub(super) async fn new() -> Self {
        let fixture = Harness::new(1).await;
        Self::from_fixture(fixture).await
    }

    pub(super) async fn from_fixture(fixture: Harness) -> Self {
        let mut runtime = Self::initialize(fixture).await;
        // A wait of a second is worth an incident at one look, so the poll of the harness may already have opened one.
        if runtime.fixture.runs_long() && runtime.issues().await.is_empty() {
            runtime.earlier_baseline().await;
        }
        runtime.baseline().await;
        runtime
    }

    /// The poll of a minute before saw the requests that already ran. None of them waited yet, so whatever they wait for
    /// opens its incident in the next poll, the first one that sees it.
    async fn earlier_baseline(&mut self) {
        const MINUTE: u64 = 60_000;
        let activity = self.fixture.backend.activity.clone();
        let earlier = activity.records.iter().filter_map(|record| {
            let TelemetryRecord::Activity(row) = record else { return Some(record.clone()) };
            let mut row = row.clone();
            (row.wait, row.waiting_on_lock) = (None, row.waiting_on_lock.map(|_| false));
            if let Some(elapsed) = row.elapsed_ms {
                row.elapsed_ms = Some(culprit_model::Counter::new(elapsed.get().checked_sub(MINUTE)?));
            }
            Some(TelemetryRecord::Activity(row))
        });
        let earlier = earlier.collect();
        self.baseline_after(-chrono::Duration::minutes(1), earlier).await;
        assert!(self.issues().await.is_empty(), "one poll can't know whether a request works in rounds");
        self.fixture.backend.activity = activity;
        self.started -= self.scheduler.wait_allowed(self.started.elapsed(), |_| false);
    }

    /// The Harness already sealed this original through the same factory/Outbox owner. Resume scheduler
    /// bookkeeping from that confirmed capture instead of inventing a second historical native discovery.
    pub(super) async fn from_captured_fixture(fixture: Harness) -> Self {
        let mut runtime = Self::initialize(fixture).await;
        let Work::Scheduled(_) = runtime.scheduler.take_allowed(runtime.started.elapsed(), |_| false).unwrap().unwrap()
        else {
            panic!("one existing captured baseline")
        };
        runtime.persist_admission().await;
        runtime.finish(Outcome::Complete).await;
        runtime.investigations.bindings = std::mem::take(&mut runtime.fixture.bindings);
        runtime
    }

    async fn initialize(fixture: Harness) -> Self {
        let mut scheduler = Scheduler::new(&fixture.inventory, "one").unwrap();
        let started = Instant::now();
        let state = scheduler.initial_state(started.elapsed(), chrono::Utc::now()).unwrap();
        scheduler.persisted(fixture.journal.initialize_scheduler(state).await.unwrap()).unwrap();
        let mut investigations = Investigations::new(&fixture.inventory, "one");
        let bindings = &mut investigations.bindings;
        for time in [&mut bindings.planning_time, &mut bindings.search_time] {
            *time = RoundTime::of(Duration::from_secs(120));
        }
        Self { fixture, investigations, scheduler, started, crowded: false }
    }

    /// Another poll that sees the same.
    pub(super) async fn baseline_again(&mut self) {
        self.started -= self.scheduler.wait_allowed(self.started.elapsed(), |_| false);
        self.baseline().await;
    }

    pub(super) async fn baseline(&mut self) {
        let Work::Scheduled(job) = self.scheduler.take_allowed(self.started.elapsed(), |_| false).unwrap().unwrap()
        else {
            panic!("the initial periodic baseline runs before any targeted work")
        };
        self.persist_admission().await;
        let admitted = AdmittedBackend::new(&self.fixture.backend, Instant::now());
        let result = work::execute(
            &admitted,
            &self.fixture.journal,
            &mut CaptureStorage::local(&mut self.fixture.outbox),
            &job,
            &CancellationToken::new(),
            chrono::Utc::now(),
        )
        .await
        .unwrap();
        assert_eq!(result.event.status, CollectionStatus::Complete);
        self.investigations
            .completed_baseline(&job, &result, admitted.used_route_revision(), &mut self.fixture.outbox)
            .await
            .unwrap();
        self.finish(result.outcome).await;
        let policies = self.policies();
        drain_pending(&mut self.fixture.outbox, &policies, &CancellationToken::new(), None).await.unwrap();
    }

    pub(super) fn policies(&self) -> DiagnosticPolicies {
        let policies = if self
            .fixture
            .backend
            .shared
            .as_ref()
            .is_some_and(|frame| diagnostic_original_source_kind(&frame.source).is_none())
        {
            // The database point was sealed before selecting this independent shared-resource route.
            DiagnosticPolicies::for_activity("saved-source", CollectionSubject::Database, ActivityPolicy::default())
        } else {
            DiagnosticPolicies::from_inventory(&self.fixture.inventory, "one")
        };
        let recipes = std::iter::once(self.fixture.backend.recipe.clone())
            .chain(self.fixture.backend.additional_recipes.iter().cloned())
            .collect();
        let mut policies = policies.unwrap();
        // As in the service, a connection whose list of reads is invalid goes on without it.
        if let Err(error) = policies.set_recipes("saved-source", recipes) {
            assert!(!self.fixture.backend.recipe.is_valid(), "{error}");
        }
        policies.set_crowded(&self.crowded.then(|| "saved-source".to_owned()).into_iter().collect());
        policies
    }

    pub(super) async fn complete_empty_baseline(&mut self) {
        self.next_baseline(vec![]).await;
    }

    /// What many wait for, such as a page or a worker, is quiet between two waits. So its incident ends only when polls saw
    /// nobody wait for it for fifteen minutes.
    pub(super) async fn fifteen_quiet_minutes(&mut self) {
        for _ in 0..8 {
            self.baseline_after(chrono::Duration::minutes(2), vec![]).await;
        }
    }

    /// The next poll, a second later by the clock of the database, sees exactly these sessions.
    pub(super) async fn next_baseline(&mut self, records: Vec<TelemetryRecord>) {
        self.baseline_after(chrono::Duration::seconds(1), records).await;
    }

    pub(super) async fn baseline_after(&mut self, pause: chrono::Duration, records: Vec<TelemetryRecord>) {
        self.poll_after(pause, records, |_| {}).await;
    }

    /// The next poll as `change` leaves it, for one that doesn't see every session.
    pub(super) async fn next_poll(
        &mut self,
        records: Vec<TelemetryRecord>,
        change: impl FnOnce(&mut ActivitySnapshotDescription),
    ) {
        self.poll_after(chrono::Duration::seconds(1), records, change).await;
    }

    async fn poll_after(
        &mut self,
        pause: chrono::Duration,
        records: Vec<TelemetryRecord>,
        change: impl FnOnce(&mut ActivitySnapshotDescription),
    ) {
        let activity = &mut self.fixture.backend.activity;
        let SourceObservation::Activity { snapshot: frame, .. } = &mut activity.source.observation else { panic!() };
        let at = chrono::DateTime::parse_from_rfc3339(&frame.at).unwrap() + pause;
        frame.at = at.to_rfc3339();
        frame.observed_from = frame.at.clone();
        frame.observed_until = (at + chrono::Duration::seconds(1)).to_rfc3339();
        frame.native_rows = records.len() as u32;
        frame.observations = records.len() as u32;
        frame.counted = Default::default();
        frame.coverage = StateSourceCoverage::collected(activity.source.source.clone(), records.len() as u32);
        change(frame);
        activity.records = records;
        self.started -= self.scheduler.wait_allowed(self.started.elapsed(), |_| false);
        self.baseline().await;
    }

    pub(super) async fn enroll(&mut self) -> bool {
        self.try_enroll(None).await.unwrap()
    }

    pub(super) async fn try_enroll(
        &mut self,
        recovery: Option<&dyn RecoveryStore<NativeRange>>,
    ) -> culprit_model::Result<bool> {
        self.investigations
            .prepare(
                &self.fixture.backend,
                &self.fixture.journal,
                &mut CaptureStorage { outbox: &mut self.fixture.outbox, recovery },
                &mut self.scheduler,
                self.started,
                &CancellationToken::new(),
            )
            .await
    }

    pub(super) async fn take_focus(&mut self) -> FocusedJob {
        // Only advance scheduler control time. Native capture uses its real admission instant and deadlines.
        self.started -=
            self.scheduler.wait_allowed(self.started.elapsed(), |job| self.investigations.route_available(job));
        let now = self.started.elapsed();
        assert!(
            self.scheduler.take_allowed(now, |_| false).unwrap().is_none(),
            "targeted work requires the selected live route"
        );
        let Work::Focused(job) =
            self.scheduler.take_allowed(now, |job| self.investigations.route_available(job)).unwrap().unwrap()
        else {
            panic!("the periodic baseline is not due again")
        };
        self.persist_admission().await;
        job
    }

    async fn persist_admission(&mut self) {
        let update = self.scheduler.admission_checkpoint(self.started.elapsed(), chrono::Utc::now()).unwrap();
        self.scheduler.persisted(self.fixture.journal.update_scheduler(update).await.unwrap()).unwrap();
    }

    pub(super) async fn execute(&mut self, job: &FocusedJob) -> WorkResult {
        self.try_execute(job).await.unwrap()
    }

    pub(super) async fn try_execute(&mut self, job: &FocusedJob) -> culprit_model::Result<WorkResult> {
        self.try_execute_from(job, None).await
    }

    pub(super) async fn try_execute_from(
        &mut self,
        job: &FocusedJob,
        recovery: Option<&dyn RecoveryStore<NativeRange>>,
    ) -> culprit_model::Result<WorkResult> {
        let admitted = AdmittedBackend::new(&self.fixture.backend, Instant::now());
        let mut result = self
            .investigations
            .execute(
                &self.fixture.backend,
                &admitted,
                &self.fixture.journal,
                &mut CaptureStorage { outbox: &mut self.fixture.outbox, recovery },
                job,
                &CancellationToken::new(),
            )
            .await;
        if let Ok(result) = &mut result {
            let now = self.started.elapsed();
            self.investigations.completed_focus(&self.fixture.journal, job, result, now).await?;
        }
        result
    }

    pub(super) async fn finish(&mut self, outcome: Outcome) {
        self.scheduler.finish(self.started.elapsed(), outcome).unwrap();
        self.persist_completion().await;
    }

    /// The next periodic read asks the server for its load, and this is what it finds.
    pub(super) async fn refuse_a_read(&mut self, load: PressureReading) {
        self.started -= self.scheduler.wait_allowed(self.started.elapsed(), |_| false);
        let read = self.scheduler.take_allowed(self.started.elapsed(), |_| false).unwrap().unwrap();
        assert!(matches!(read, Work::Scheduled(_)));
        self.persist_admission().await;
        let refused_by = Some(RefusedBy { scope: load.scope, resource: load.load().map(|load| load.resource) });
        let check = LoadCheck { refused_by, reading: Some(load), ..LoadCheck::default() };
        self.scheduler.settle(self.started.elapsed(), Outcome::Pressure, ReadCost::default(), &check).unwrap();
        self.persist_completion().await;
    }

    async fn persist_completion(&mut self) {
        let update = self.scheduler.completion_checkpoint(self.started.elapsed(), chrono::Utc::now()).unwrap();
        self.scheduler.persisted(self.fixture.journal.update_scheduler(update).await.unwrap()).unwrap();
    }

    pub(super) async fn reconcile(&mut self) {
        self.investigations
            .reconcile(
                &self.fixture.backend,
                &self.fixture.journal,
                &mut CaptureStorage::local(&mut self.fixture.outbox),
                &mut self.scheduler,
                self.started,
                &CancellationToken::new(),
            )
            .await
            .unwrap();
    }

    pub(super) async fn only_issue(&self) -> Option<DiagnosticAnalysisIssue> {
        let [(_, issue)] = self.issues().await.try_into().expect("one incident");
        issue
    }

    pub(super) async fn only_incident(&self) -> DiagnosticEpisode {
        let page = self.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
        let episodes = page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes).collect::<Vec<_>>();
        let [episode] = <[_; 1]>::try_from(episodes).expect("one incident");
        episode
    }

    /// How often the only incident was written down so far. Each one goes to the archive and to the warehouse.
    pub(super) async fn written(&self) -> u64 {
        self.only_incident().await.revision.get()
    }

    /// The incidents in the order in which a round of planning goes through them, and what each says.
    pub(super) async fn issues(&self) -> Vec<(String, Option<DiagnosticAnalysisIssue>)> {
        let page = self.fixture.outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, None, 10).await.unwrap();
        let episodes = page.checkpoints.into_iter().flat_map(|checkpoint| checkpoint.episodes);
        episodes.map(|episode| (episode.id.clone(), episode.into_history().issue)).collect()
    }

    /// What the fleet does right after a poll or a follow-up of its only database.
    pub(super) async fn follow_read(&mut self) {
        self.follow_read_of(0).await;
    }

    pub(super) async fn follow_read_of(&mut self, target: usize) {
        let owners = QueueOwners {
            backend: &self.fixture.backend,
            journal: &self.fixture.journal,
            storage: &mut CaptureStorage::local(&mut self.fixture.outbox),
            scheduler: &mut self.scheduler,
        };
        let target = &self.fixture.inventory.targets[target].id;
        self.investigations.follow_read(owners, self.started, target, &CancellationToken::new()).await.unwrap();
    }

    /// What came of the newest poll.
    pub(super) async fn revisions_of_last_poll(&self) -> Vec<DiagnosticRevision> {
        self.revisions(&self.last_poll().await).await
    }

    pub(super) async fn last_poll(&self) -> CaptureIdentity {
        let status = self.fixture.outbox.status(100, None).await.unwrap();
        let polls = status.entries.into_iter();
        let polls = polls.filter(|entry| matches!(entry.request.selection, CollectionSelection::Activity { .. }));
        let last = polls.max_by_key(|entry| entry.capture.revision.as_ref().unwrap().sequence.parse::<u64>().unwrap());
        last.expect("a poll").capture
    }

    pub(super) async fn revisions(&self, parent: &CaptureIdentity) -> Vec<DiagnosticRevision> {
        let [only] = self.transitions(parent).await.try_into().expect("one input owns one offline transition");
        only
    }

    /// The analysis of an input, and then what became of the questions that it raised.
    pub(super) async fn transitions(&self, parent: &CaptureIdentity) -> Vec<Vec<DiagnosticRevision>> {
        self.analyses(|input| input == parent).await
    }

    /// Every state of this incident from the first one on, read back from the files of the queue.
    pub(super) async fn stored_revisions(&self, incident: &str) -> Vec<DiagnosticRevision> {
        let stored = self.analyses(|_| true).await.into_iter().flatten();
        let mut stored = stored.filter(|revision| revision.episode.id == incident).collect::<Vec<_>>();
        stored.sort_by_key(|revision| revision.episode.revision.get());
        stored
    }

    /// What each stored analysis of such an input has changed.
    async fn analyses(&self, of: impl Fn(&CaptureIdentity) -> bool) -> Vec<Vec<DiagnosticRevision>> {
        let status = self.fixture.outbox.status(100, None).await.unwrap();
        let mut transitions = Vec::new();
        let copies = tempfile::tempdir().unwrap();
        for entry in &status.entries {
            if !matches!(&entry.request.selection, CollectionSelection::Diagnostics { parent, .. } if of(&parent.capture))
            {
                continue;
            }
            let directory = copies.path().join(&entry.capture.observation_id);
            let outbox = self.fixture._directory.path().join("outbox");
            let rows = replay(&outbox, &entry.capture, &directory).await.into_iter();
            transitions.push(
                rows.filter_map(|row| match row.record {
                    TelemetryRecord::Operational(culprit_core::Observation {
                        body: culprit_core::ObservationBody::DiagnosticRevision(revision),
                        ..
                    }) => Some(*revision),
                    TelemetryRecord::DiagnosticCheckpoint(_) => None,
                    _ => panic!(
                        "offline history must reference original native evidence, without duplicating its payload"
                    ),
                })
                .collect(),
            );
        }
        transitions
    }

    pub(super) fn native_calls(&self) -> [usize; 5] {
        let calls = &self.fixture.backend.calls;
        [&calls.captured, &calls.opened, &calls.observed, &calls.verified, &calls.closed]
            .map(|count| count.load(Ordering::SeqCst))
    }
}

pub(super) async fn replay(path: &Path, capture: &CaptureIdentity, destination: &Path) -> Vec<ExportedRecord> {
    let replayed =
        Outbox::replay(crate::collector::capture::test_capture_admission(), path, &capture.observation_id, destination)
            .await
            .unwrap();
    assert_eq!(replayed.capture, *capture);
    let manifest: CollectionManifest =
        serde_json::from_slice(&std::fs::read(destination.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest.status, CollectionStatus::Complete);
    manifest
        .files
        .iter()
        .flat_map(|file| {
            std::fs::read_to_string(destination.join(&file.file))
                .unwrap()
                .lines()
                .map(|line| serde_json::from_str(line).unwrap())
                .collect::<Vec<_>>()
        })
        .collect()
}

#[tokio::test]
async fn admitted_missing_focus_keeps_lineage_and_original_after_terminal_retirement_and_restart() {
    // The receipt and native frame are synthetic; this exercises ownership, not native-cost qualification.
    let mut runtime = Runtime::new().await;
    assert_eq!(runtime.native_calls(), [1; 5]);
    assert!(runtime.enroll().await);
    let intents = runtime.fixture.journal.focused_intents().await.unwrap();
    assert_eq!(intents.len(), 1);
    let intent = intents[0].clone();
    let key = intent.key().unwrap();
    let original = runtime.fixture.outbox.diagnostic_evidence(intent.focus.parent()).await.unwrap();
    assert_eq!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap(), vec![key.clone()]);

    let job = runtime.take_focus().await;
    assert_eq!(job.key, key);
    let result = runtime.execute(&job).await;
    assert_eq!(runtime.native_calls(), [2; 5], "both real capture owners must close their source");
    assert_eq!(result.event.status, CollectionStatus::Complete);
    let SourceObservation::Snapshot {
        snapshot,
        scope:
            Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::mssql_test_ext::MssqlFact::FocusedPageWaitScope { result: focused },
            )),
        ..
    } = &result.source.as_ref().unwrap().observation
    else {
        panic!()
    };
    assert_eq!(snapshot.records, 0);
    assert_eq!(&focused.focus, intent.focus.page_wait().unwrap());
    assert_eq!(focused.request, PageWaitRequestState::Missing);
    assert_eq!(focused.wait, PageWaitRelation::Unqualified);
    let Outcome::FocusedComplete { result: capture } = &result.outcome else {
        panic!("a sealed native result is distinct from completed analysis")
    };
    let capture = capture.clone();
    let manifest = runtime.fixture.outbox.verify(&capture.capture.observation_id).await.unwrap();
    assert_eq!(manifest.investigation_intent().unwrap(), Some(&intent));
    let input = runtime
        .fixture
        .outbox
        .diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    assert_eq!(input.parent, capture);
    assert!(input.rows.is_empty());
    assert_eq!(input.source, *result.source.as_ref().unwrap());
    runtime.finish(result.outcome).await;

    runtime.reconcile().await;
    assert!(
        runtime.fixture.journal.focused_intent(&key).await.unwrap().is_some(),
        "unconsumed focused results retain canonical intent"
    );
    assert!(matches!(runtime.scheduler.focused_state(&key).unwrap().status, FocusStatus::Completed { .. }));
    assert_eq!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap(), vec![key.clone()]);

    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );
    assert_eq!(runtime.native_calls(), [2; 5], "the same worker never reopens the source");
    assert_eq!(
        runtime.fixture.outbox.diagnostic_input_state(&capture, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap(),
        DiagnosticInputState::Consumed
    );
    let revisions = runtime.revisions(&capture.capture).await;
    assert_eq!(revisions.len(), 1);
    let episode = &revisions[0].episode;
    assert_eq!(episode.id, intent.episode_id);
    assert_eq!(episode.latest, intent.focus.parent().clone());
    assert_eq!(episode.lifecycle, DiagnosticLifecycle::Active, "others can still wait for the page");
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    assert!(episode.report.is_none(), "a missing participant never supplies a mapped target or causal report");
    assert_eq!(runtime.fixture.outbox.diagnostic_evidence(intent.focus.parent()).await.unwrap(), original);

    runtime.reconcile().await;
    assert!(runtime.fixture.journal.focused_intent(&key).await.unwrap().is_none());
    assert!(runtime.scheduler.focused_keys().is_empty());
    assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().is_empty());
    let stage = intent.episode_stage_key().unwrap();
    let remembers = |stage: Option<FocusedStage>| {
        let Some(FocusedStage::Cancelled { key: asked, may_be_asked_again: false }) = stage else { return false };
        asked == key
    };
    assert!(
        remembers(runtime.fixture.journal.focused_stage(&stage).await.unwrap()),
        "only a later poll of the page can ask again"
    );
    assert!(!runtime.enroll().await, "the same question gets the same answer");

    let Harness { _directory: directory, inventory, outbox, journal, backend, .. } = runtime.fixture;
    drop(outbox);
    drop(journal);
    let mut reopened =
        Outbox::open(crate::collector::capture::test_capture_admission(), &directory.path().join("outbox")).unwrap();
    let recovered = reopened.recover().await.unwrap();
    assert_eq!((recovered.interrupted, recovered.quarantined, recovered.source_debts), (0, 0, 0));
    assert_eq!(reopened.diagnostic_evidence(intent.focus.parent()).await.unwrap(), original);
    let replayed = replay(
        &directory.path().join("outbox"),
        &intent.focus.parent().capture,
        &directory.path().join("original-after-restart"),
    )
    .await;
    assert_eq!(replayed, vec![original.1]);
    let restored =
        reopened.diagnostic_input(&capture.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION).await.unwrap();
    assert!(matches!(
        restored.source.observation,
        SourceObservation::Snapshot {
            scope: Some(culprit_core::facts::EngineFact::Mssql(
                crate::capture_fixtures::mssql_test_ext::MssqlFact::FocusedPageWaitScope { .. }
            )),
            ..
        }
    ));
    assert_eq!(
        reopened.verify(&capture.capture.observation_id).await.unwrap().investigation_intent().unwrap(),
        Some(&intent)
    );
    let journal =
        crate::collector::fleet::FleetJournal::open(&directory.path().join("fleet"), &inventory, "one").await.unwrap();
    assert!(journal.focused_intents().await.unwrap().is_empty());
    assert!(remembers(journal.focused_stage(&stage).await.unwrap()));
    assert_eq!(backend.calls.captured.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_wait_that_a_complete_poll_saw_end_is_not_asked_about_any_more() {
    let mut runtime = Runtime::new().await;
    assert!(runtime.enroll().await);
    let [key] = runtime.scheduler.focused_keys().try_into().unwrap();
    let intent = runtime.fixture.journal.focused_intent(&key).await.unwrap().unwrap();
    runtime.fifteen_quiet_minutes().await;
    let ended = runtime.revisions_of_last_poll().await;
    let [ended] = ended.as_slice() else { panic!("one incident ended") };
    assert_eq!(ended.episode.id, intent.episode_id);
    assert_eq!(ended.episode.lifecycle, DiagnosticLifecycle::Resolved);
    assert!(matches!(ended.episode.recovery, Some(DiagnosticRecoveryProof::CompleteScope { .. })));
    assert_eq!(ended.episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(ended.episode.issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
    runtime.follow_read().await;
    assert!(runtime.scheduler.focused_keys().is_empty(), "the queued question left with the wait");
    let receipt = runtime.fixture.journal.focused_receipt(&intent.episode_stage_key().unwrap()).await.unwrap().unwrap();
    assert_eq!(receipt.settlement, FocusedSettlement::Cancelled { reason: DiagnosticAnalysisIssue::NativeContextGone });
    assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().is_empty());
    assert!(!runtime.enroll().await);
    assert_eq!(runtime.native_calls(), [9; 5], "nine polls and no follow-up");
}

#[tokio::test]
async fn a_follow_up_that_finds_no_gap_between_the_polls_says_so_from_the_second_poll_on() {
    let mut runtime = Runtime::initialize(Harness::new(1).await).await;
    let mut waiting = runtime.fixture.backend.activity.records.clone();
    // The fixture has already polled its own wait once, so this is another one.
    runtime.fifteen_quiet_minutes().await;
    let TelemetryRecord::Activity(request) = &mut waiting[0] else { panic!() };
    request.key.session.id = "200".into();
    for (crowded, reason) in [
        // Its follow-up may start right after the poll that sees it first.
        (true, DiagnosticAnalysisIssue::Queued),
        (true, DiagnosticAnalysisIssue::NoGapBetweenPolls),
        (false, DiagnosticAnalysisIssue::Queued),
    ] {
        runtime.crowded = crowded;
        runtime.next_baseline(waiting.clone()).await;
        assert_eq!(runtime.only_issue().await, Some(reason));
    }
}

#[tokio::test]
async fn uncertain_result_retires_the_full_intent_but_keeps_a_compact_replay_receipt() {
    let mut runtime = Runtime::new().await;
    runtime.fixture.backend.focus_request = PageWaitRequestState::Unverified;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let intent = runtime.fixture.journal.focused_intent(&job.key).await.unwrap().unwrap();
    let result = runtime.execute(&job).await;
    let Outcome::FocusedComplete { result: captured } = &result.outcome else { panic!() };
    let captured = captured.clone();
    runtime.finish(result.outcome).await;
    let policies = runtime.policies();
    assert_eq!(
        analyze_pending(&mut runtime.fixture.outbox, &policies, &CancellationToken::new(), 10, None).await.unwrap(),
        1
    );

    let revisions = runtime.revisions(&captured.capture).await;
    assert_eq!(revisions.len(), 1);
    assert_eq!(revisions[0].episode.lifecycle, DiagnosticLifecycle::Active, "one request says nothing about the page");
    assert_eq!(revisions[0].episode.analysis, DiagnosticAnalysisStatus::Unresolved);
    assert_eq!(revisions[0].episode.issue, Some(DiagnosticAnalysisIssue::EvidenceUnavailable));
    assert!(revisions[0].episode.recovery.is_none(), "an unverified request proves no recovery");
    runtime.reconcile().await;
    assert!(runtime.fixture.journal.focused_intent(&job.key).await.unwrap().is_none());
    assert!(runtime.scheduler.focused_keys().is_empty());
    assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().is_empty());
    assert!(matches!(
        runtime.fixture.journal.focused_stage(&intent.episode_stage_key().unwrap()).await.unwrap(),
        Some(FocusedStage::Completed)
    ));
    let receipt = runtime.fixture.journal.focused_receipt(&intent.episode_stage_key().unwrap()).await.unwrap().unwrap();
    assert_eq!(receipt.key, job.key);
    assert_eq!(receipt.episode_id, intent.episode_id);
    assert_eq!(receipt.settlement, FocusedSettlement::Completed { result: captured });
    assert!(
        !runtime.enroll().await,
        "the consumed stage cannot silently repeat while native visibility remains uncertain"
    );
    assert_eq!(runtime.native_calls(), [2; 5]);
}

#[tokio::test]
async fn route_replacement_after_enrollment_withholds_before_factory_or_capture() {
    let mut runtime = Runtime::new().await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    runtime.fixture.backend.changed.store(true, Ordering::SeqCst);
    let result = runtime.execute(&job).await;
    assert_eq!(result.event.status, CollectionStatus::Incomplete(CollectionStop::SourceChanged));
    assert!(result.event.capture.is_none());
    assert!(matches!(result.outcome, Outcome::FocusedRetry { attempt: None, .. }));
    assert_eq!(runtime.native_calls(), [1; 5]);
    let intent = runtime.fixture.journal.focused_intent(&job.key).await.unwrap().unwrap();
    let input = runtime
        .fixture
        .outbox
        .diagnostic_input(&intent.focus.parent().capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
        .await
        .unwrap();
    let episode =
        input.checkpoint.unwrap().episodes.into_iter().find(|episode| episode.id == intent.episode_id).unwrap();
    assert_eq!(episode.analysis, DiagnosticAnalysisStatus::Deferred);
    assert_eq!(episode.issue, Some(DiagnosticAnalysisIssue::SourceChanged));
    runtime.finish(result.outcome).await;
}

/// Shortly after a wait for a lock a read can still find what the sessions ran, so a busy server is asked a while longer.
/// The samples of this test are years old, so its first try after the trouble is the last one.
#[tokio::test]
async fn a_busy_server_ends_the_general_question_only_long_after_the_trouble() {
    let mut runtime = super::chain::on_a_server_that_remembers().await;
    assert!(runtime.enroll().await);
    runtime.fixture.backend.focus_failure = Some(CollectionStop::Pressure);
    let put_off = Some(DiagnosticAnalysisIssue::PutOff { load: too_busy() });
    for _ in 0..8 {
        let job = runtime.take_focus().await;
        let result = runtime.execute(&job).await;
        runtime.finish(result.outcome).await;
        runtime.reconcile().await;
        let incident = runtime.only_incident().await;
        assert_eq!((incident.analysis, &incident.issue), (DiagnosticAnalysisStatus::Deferred, &put_off));
    }
    runtime.fifteen_quiet_minutes().await;
    let over = runtime.only_incident().await;
    assert_eq!((over.lifecycle, &over.issue), (DiagnosticLifecycle::Resolved, &put_off));
    assert!(over.has_owed_question());

    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    runtime.finish(result.outcome).await;
    runtime.reconcile().await;
    assert!(runtime.issues().await.is_empty(), "nothing is owed any more");
    assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
}

#[tokio::test]
async fn quiet_failed_and_withheld_attempts_can_retire_after_analysis_becomes_terminal() {
    for failed_read in [true, false] {
        let mut runtime = Runtime::new().await;
        assert!(runtime.enroll().await);
        let job = runtime.take_focus().await;
        let intent = runtime.fixture.journal.focused_intent(&job.key).await.unwrap().unwrap();
        let original = runtime.fixture.outbox.diagnostic_evidence(intent.focus.parent()).await.unwrap();
        let before = runtime
            .fixture
            .outbox
            .diagnostic_input(&intent.focus.parent().capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
            .await
            .unwrap()
            .checkpoint
            .unwrap()
            .episodes
            .into_iter()
            .find(|episode| episode.id == intent.episode_id)
            .unwrap();
        let expected_work = if failed_read {
            runtime.fixture.backend.focus_failure = Some(CollectionStop::SourceNotReady);
            SourceWorkState::Quiescent
        } else {
            runtime.fixture.backend.changed.store(true, Ordering::SeqCst);
            SourceWorkState::NotStarted
        };
        let result = runtime.execute(&job).await;
        assert!(matches!(&result.outcome, Outcome::FocusedRetry { source_work, .. } if *source_work == expected_work));
        let calls = if failed_read { [2, 2, 2, 1, 2] } else { [1; 5] };
        assert_eq!(
            runtime.native_calls(),
            calls,
            "a failed read still closes its native owner; a withheld attempt never opens it"
        );
        runtime.finish(result.outcome).await;
        let state = runtime.scheduler.focused_state(&job.key).unwrap();
        assert_eq!(runtime.fixture.journal.scheduler().await.unwrap().unwrap().focused[&job.key].attempts, 1);
        assert_eq!(state.source_work, expected_work);
        assert!(runtime.fixture.journal.focused_intent(&job.key).await.unwrap().is_some());
        let current = runtime
            .fixture
            .outbox
            .diagnostic_input(&intent.focus.parent().capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
            .await
            .unwrap()
            .checkpoint
            .unwrap()
            .episodes
            .into_iter()
            .find(|episode| episode.id == intent.episode_id)
            .unwrap();
        assert!(current.revision > before.revision);
        let mut expected = before;
        expected.revision = current.revision;
        expected.told.clone_from(&current.told);
        expected.analysis = DiagnosticAnalysisStatus::Deferred;
        expected.issue = Some(if failed_read {
            DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: Some(CollectionStop::SourceNotReady) }
        } else {
            DiagnosticAnalysisIssue::SourceChanged
        });
        assert!(current.investigation_event.is_some(), "every settled attempt has immutable owner history");
        expected.investigation_event = current.investigation_event.clone();
        assert_eq!(
            current, expected,
            "settled retry changes analysis state without rewriting native lifecycle, scope or evidence"
        );
        assert_eq!(runtime.fixture.outbox.diagnostic_evidence(intent.focus.parent()).await.unwrap(), original);
        assert_eq!(runtime.native_calls(), calls, "persisted retry-state inspection performs no native work");

        set_analysis(
            &mut runtime.fixture.outbox,
            intent.focus.parent(),
            &intent.episode_id,
            DiagnosticAnalysisStatus::Unresolved,
            Some(DiagnosticAnalysisIssue::EvidenceUnavailable),
        )
        .await
        .unwrap();
        runtime.reconcile().await;
        assert!(runtime.fixture.journal.focused_intent(&job.key).await.unwrap().is_none());
        assert!(runtime.scheduler.focused_keys().is_empty());
        assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().is_empty());
        let receipt =
            runtime.fixture.journal.focused_receipt(&intent.episode_stage_key().unwrap()).await.unwrap().unwrap();
        assert_eq!(receipt.key, job.key);
        assert_eq!(receipt.settlement, FocusedSettlement::Cancelled { reason: DiagnosticAnalysisIssue::PolicyChanged });
        assert_eq!(runtime.native_calls(), calls, "terminal settlement cannot open another source");
    }
}

#[tokio::test]
async fn an_interrupted_admission_cannot_release_its_parent_when_analysis_later_ends() {
    let mut runtime = Runtime::new().await;
    assert!(runtime.enroll().await);
    let job = runtime.take_focus().await;
    let intent = runtime.fixture.journal.focused_intent(&job.key).await.unwrap().unwrap();
    assert_eq!(runtime.native_calls(), [1; 5], "the test interrupts after durable admission and before the callback");
    let saved = runtime.fixture.journal.scheduler().await.unwrap().unwrap();
    let mut restored = Scheduler::new(&runtime.fixture.inventory, "one").unwrap();
    let now = std::time::Duration::ZERO;
    restored.restore(saved, now, chrono::Utc::now()).unwrap();
    let update = restored.resumed_admission_checkpoint(now, chrono::Utc::now()).unwrap().unwrap();
    restored.persisted(runtime.fixture.journal.update_scheduler(update).await.unwrap()).unwrap();
    runtime.scheduler = restored;
    runtime.started = Instant::now();
    assert_eq!(runtime.scheduler.focused_state(&job.key).unwrap().source_work, SourceWorkState::Unconfirmed);

    set_analysis(
        &mut runtime.fixture.outbox,
        intent.focus.parent(),
        &intent.episode_id,
        DiagnosticAnalysisStatus::Unresolved,
        Some(DiagnosticAnalysisIssue::EvidenceUnavailable),
    )
    .await
    .unwrap();
    runtime.reconcile().await;
    assert!(runtime.fixture.journal.focused_intent(&job.key).await.unwrap().is_some());
    assert_eq!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap(), vec![job.key.clone()]);
    assert_eq!(runtime.scheduler.focused_state(&job.key).unwrap().source_work, SourceWorkState::Unconfirmed);
    assert_eq!(runtime.native_calls(), [1; 5], "recovery must not infer native shutdown or run a replacement source");
}

#[tokio::test]
async fn unqualified_catalog_or_refused_cost_artifact_never_enrolls_or_opens_a_focus() {
    for unqualified in [true, false] {
        let mut runtime = Runtime::new().await;
        if unqualified {
            runtime.fixture.backend.recipe.admission = RecipeAdmission::Unqualified;
        } else {
            runtime.fixture.backend.accept = false;
        }
        assert!(!runtime.enroll().await);
        assert!(runtime.fixture.journal.focused_intents().await.unwrap().is_empty());
        assert!(runtime.scheduler.focused_keys().is_empty());
        assert!(runtime.fixture.outbox.investigation_parent_keys().await.unwrap().is_empty());
        assert_eq!(runtime.native_calls(), [1; 5]);
        assert_eq!(runtime.fixture.backend.verified.load(Ordering::SeqCst), usize::from(!unqualified));
        if unqualified {
            assert_eq!(runtime.fixture.backend.components.load(Ordering::SeqCst), 0);
        }
    }
}

/// Another read of the runtime's only target, and what it came to.
pub(super) fn sibling_read(
    runtime: &Runtime,
    collection: ScheduledCollection,
    work: FleetWork,
    status: CollectionStatus,
) -> (Job, WorkResult) {
    let mut scheduler = Scheduler::new(&runtime.fixture.inventory, "one").unwrap();
    let Work::Scheduled(mut job) = scheduler.take(std::time::Duration::ZERO).unwrap().unwrap() else {
        panic!("missing baseline")
    };
    job.schedule.collection = collection;
    let result = WorkResult {
        event: FleetCollectionEvent {
            target: job.target.clone(),
            connection: job.connection.clone(),
            schedule: "sibling".into(),
            work,
            status,
            native_coverage: None,
            unavailable_sources: vec![],
            cut_lists: vec![],
            untracked_sessions: None,
            hidden_start: None,
            resting_definitions: None,
            capture: None,
            error_code: None,
            diagnostic: None,
            next_allowed_seconds: None,
            gap: None,
            refused_followup: None,
            followup_delay_ms: None,
            past_load: false,
            times: Default::default(),
        },
        source: None,
        cost: Default::default(),
        measured_loads: Default::default(),
        outcome: Outcome::More,
        refused: None,
        needs_recovery: false,
        changed: None,
        doubt: None,
    };
    (job, result)
}

#[tokio::test]
async fn another_read_ends_a_route_only_when_it_went_another_way() {
    let mut runtime = Runtime::new().await;
    let target = runtime.fixture.inventory.targets[0].id.clone();
    let binding = runtime.investigations.bindings.get(&target).unwrap();
    let (source, revision) = (binding.source.clone(), binding.revision.clone());
    let history = ScheduledCollection::QueryHistory { lookback_seconds: 7200, reconcile_seconds: 7200 };
    let deadlocks = ScheduledCollection::DeadlockHistory { window_seconds: 3600, overlap_seconds: 60 };
    let counters = ScheduledCollection::Snapshot { dataset: SnapshotDataset::StatementCounters };
    let activity = ScheduledCollection::Activity { policy: ActivityPolicy::default() };
    let failed = CollectionStatus::Incomplete(CollectionStop::SourceUnavailable);
    let slow = CollectionStatus::Incomplete(CollectionStop::TimedOut);
    let mut wrong = Vec::new();
    for (collection, work) in [
        (&history, FleetWork::SkipCommitted),
        (&history, FleetWork::DiscoverIntervals),
        (&history, FleetWork::ReadDefinitions),
        (&history, FleetWork::Capture),
        (&deadlocks, FleetWork::Capture),
        (&counters, FleetWork::Capture),
        (&activity, FleetWork::Capture),
    ] {
        for status in [CollectionStatus::Complete, failed.clone(), slow.clone()] {
            for (route, same_way) in [(Some(revision.as_str()), true), (None, true), (Some("different-route"), false)] {
                runtime.investigations.bindings.observe(&target, &source, &revision).unwrap();
                let (job, result) = sibling_read(&runtime, collection.clone(), work, status.clone());
                let outbox = &mut runtime.fixture.outbox;
                runtime.investigations.completed_baseline(&job, &result, route, outbox).await.unwrap();
                // A finished poll without a usable source, or one that found no server, leaves nothing to rely on.
                let is_poll = matches!(collection, ScheduledCollection::Activity { .. });
                let stays = same_way && (!is_poll || status == slow);
                if runtime.investigations.bindings.get(&target).is_some() != stays {
                    wrong.push((collection.collection(), work, status.clone(), route.map(str::to_owned), stays));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "the route has to stay where the last value is true: {wrong:#?}");
}

/// What the poll of the runtime's only target came to, when it didn't finish.
async fn failed_poll(
    runtime: &mut Runtime,
    stopped: CollectionStop,
    code: Option<ErrorCode>,
    found: Option<CollectionDescription>,
) {
    let activity = ScheduledCollection::Activity { policy: ActivityPolicy::default() };
    let (job, mut result) = sibling_read(runtime, activity, FleetWork::Capture, CollectionStatus::Incomplete(stopped));
    result.event.error_code = code;
    result.source = found;
    let outbox = &mut runtime.fixture.outbox;
    runtime.investigations.completed_baseline(&job, &result, None, outbox).await.unwrap();
}

#[tokio::test]
async fn a_failed_poll_ends_the_route_only_when_another_server_may_answer_now() {
    use CollectionStop::*;
    let mut runtime = Runtime::new().await;
    let target = runtime.fixture.inventory.targets[0].id.clone();
    let binding = runtime.investigations.bindings.get(&target).unwrap();
    let (source, revision) = (binding.source.clone(), binding.revision.clone());
    let mut restarted = source.clone();
    let SourceObservation::Activity { snapshot, .. } = &mut restarted.observation else { panic!("an activity poll") };
    snapshot.epoch = Some("another-start".into());
    assert!(!restarted.diagnostic_scope().unwrap().same_scope(&source.diagnostic_scope().unwrap()));
    for (stopped, code, found, stays) in [
        (TimedOut, Some(ErrorCode::Timeout), None, true),
        (RowLimit, None, Some(source.clone()), true),
        (RowLimit, None, Some(restarted), false),
        (Pressure, None, None, true),
        (Cancelled, None, None, true),
        (SourceUnavailable, Some(ErrorCode::PermissionDenied), None, true),
        (SourceUnavailable, Some(ErrorCode::QueryFailed), None, true),
        (SourceUnavailable, Some(ErrorCode::ConnectionFailed), None, false),
        (SourceUnavailable, Some(ErrorCode::AuthFailed), None, false),
        (SourceUnavailable, Some(ErrorCode::Unsupported), None, false),
        (SourceUnavailable, None, None, false),
        (SourceChanged, Some(ErrorCode::QueryFailed), None, false),
    ] {
        runtime.investigations.bindings.observe(&target, &source, &revision).unwrap();
        failed_poll(&mut runtime, stopped, code, found.clone()).await;
        let found = found.is_some();
        assert_eq!(runtime.investigations.bindings.get(&target).is_some(), stays, "{stopped:?} {code:?} {found}");
    }
}

/// A regular read can finish while a question waits for its turn. It doesn't know the sessions, so it can't lead to one of
/// them, and the incident would say that its server has gone.
#[tokio::test]
async fn a_queued_question_is_still_answered_after_a_regular_read_of_the_same_server() {
    // After a change of the role, nobody knows whether the session is still there. On another server it never was.
    for (same_role, same_server) in [(true, true), (false, true), (true, false)] {
        let mut runtime = super::chain::statements::both_questions().await;
        assert!(runtime.enroll().await);
        let target = runtime.fixture.inventory.targets[0].id.clone();
        let binding = runtime.investigations.bindings.get(&target).unwrap();
        let (mut read, revision) = (binding.source.clone(), binding.revision.clone());
        let was_writable = read.source_read_context().unwrap().database_writable.unwrap();
        read.source = "mssql-cleanup".into();
        if !same_server {
            read.partition = server("another", Some("2020-01-01T00:00:00Z".into()));
        }
        read.observation = SourceObservation::Snapshot {
            snapshot: StateSnapshotDescription {
                dataset: SnapshotDataset::Cleanup,
                records: 0,
                observed_from: "2020-01-01T12:01:00.100Z".into(),
                observed_until: "2020-01-01T12:01:00.300Z".into(),
                sources: vec![StateSourceCoverage::collected("fixture-transactions".into(), 0)],
            },
            header: Some(SnapshotCaptureHeader::LocalResource {
                database_writable: was_writable == same_role,
                shared_with: None,
            }),
            scope: None,
        };
        assert!(RouteBindings::accepts_source(&read), "it could take the place of the poll");
        let cleanup = ScheduledCollection::Snapshot { dataset: SnapshotDataset::Cleanup };
        let (job, mut result) = sibling_read(&runtime, cleanup, FleetWork::Capture, CollectionStatus::Complete);
        result.source = Some(read);
        let outbox = &mut runtime.fixture.outbox;
        runtime.investigations.completed_baseline(&job, &result, Some(&revision), outbox).await.unwrap();
        let job = runtime.take_focus().await;
        // This server only plays a read that fails, and nobody asks one that isn't there any more.
        runtime.fixture.backend.focus_failure = Some(CollectionStop::TimedOut);
        let outcome = runtime.execute(&job).await.outcome;
        let was_asked = !matches!(outcome, Outcome::FocusedRetry { reason: FocusRetry::Withheld, .. });
        assert_eq!(was_asked, same_role && same_server, "same role {same_role}, same server {same_server}");
        let bound = &runtime.investigations.bindings.get(&target).unwrap().source;
        assert_eq!(bound.observation.activity().is_some(), was_asked, "{}", bound.source);
    }
}

#[tokio::test]
async fn a_queued_question_is_still_answered_after_a_poll_that_ran_out_of_time() {
    let mut runtime = Runtime::new().await;
    assert!(runtime.enroll().await);
    failed_poll(&mut runtime, CollectionStop::TimedOut, Some(ErrorCode::Timeout), None).await;
    let job = runtime.take_focus().await;
    let result = runtime.execute(&job).await;
    assert!(matches!(result.outcome, Outcome::FocusedComplete { .. }));
}
