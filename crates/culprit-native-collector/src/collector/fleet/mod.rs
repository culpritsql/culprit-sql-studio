//! Destination-independent static fleet collection. The embedding backend retains authentication and native guards.

use culprit_protocol::lost_read::{ReadEnd, RecordedSessions};
use culprit_protocol::recipes::{Asks, Trigger, WhenBusy};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionSubject, FleetCollectionEvent, FleetSummary, FleetWork,
    SourceWorkState, boxed,
    collector_fleet::{DiagnosticAttemptReceipt, IntervalDiscoveryPage, IntervalDiscoveryRequest},
};
mod admission;
mod between;
use culprit_collector_host::fleet::{admission_state, scheduler};
mod declared;
mod expiring;
mod history;
mod holds;
mod investigations;
mod journal;
pub mod onboarding;
mod resting;
mod room;
mod schedule;
mod storage;
#[cfg(any(test, feature = "test-support"))]
#[path = "tests/fixture.rs"]
pub mod test_support;
mod unobserved;
mod windows;
mod work;
pub use admission_state::MIN_RESOURCE_GAP_SECONDS;
pub use holds::{UnsettledRead, UnsettledReads, settle_outbox};
pub use journal::{FleetJournal, accept_database, recorded_gaps, saved_inventory};

use crate::collector::capture::ReadAdmission;
use crate::collector::diagnostics::Inputs;
use crate::collector::outbox::{Outbox, UnsettledCapture};
use async_trait::async_trait;
use culprit_collector::{ending::Ended, failing::Stage, service::SourceNotice};
use culprit_core::telemetry::*;
use culprit_model::locate_error;
use culprit_model::{
    Error, Result,
    error_detail::{CollectionStop, OutboxProblem},
};
use culprit_protocol::{CaptureFileDomain, CaptureFileManifest, FleetScheduleRetry};
use schedule::{Scheduler, Work};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;
use storage::CaptureStorage;
use tokio::sync::watch;
use tokio_util::sync::CancellationToken;

/// The fleet decided to wait, so nobody has to take its silence for a fault.
pub enum PlannedWait<'a> {
    /// A schedule that failed before the restart keeps the time of its next attempt.
    Retry(FleetScheduleRetry<'a>),
    /// Nothing can start any sooner. Room in the queue can end it early.
    Turn(Duration),
}

/// The selected operation asks for its admission just before it starts. When available, it has a frozen saved-route
/// revision.
pub struct FleetSourceAdmission<'a> {
    pub start: ReadAdmission<'a>,
    pub route_revision: Option<String>,
    pub investigation: Option<DiagnosticInvestigationIntent>,
    /// Authenticated standard source work, independent of any diagnostic episode.
    pub profile: Option<culprit_read::SourceProfileAdmission<RecipeSelector>>,
    /// Available only to a scheduled Query Store reader with a verified source profile.
    pub definitions: Option<culprit_protocol::query_definitions::hydration::HistoryDefinitions>,
    /// Where the reads of this collector keep the SQL that sessions show. A single read outside of it has no such place.
    pub statements: Option<std::sync::Arc<dyn culprit_protocol::query_definitions::seen::SeenStatements>>,
    /// Whether the server's load may still put this read off.
    pub when_busy: culprit_protocol::recipes::WhenBusy,
}

/// The capture owner returns native closure independently of success, storage failures or translated errors.
pub struct FleetCaptureOutcome<D: CaptureFileDomain> {
    pub result: Result<CaptureFileManifest<D>>,
    pub diagnostic: Option<Box<culprit_model::error::ErrorDiagnostic>>,
    pub source_work: SourceWorkState,
    /// Allocation belongs to the owner, independently of authentication, native description or capture success.
    pub attempt: Option<DiagnosticAttemptReceipt>,
}

/// Metadata has no capture manifest. A backend can only attest to a settled
/// refusal once the source has closed or before handing work to it.
#[derive(Debug)]
pub struct FleetMetadataFailure {
    pub error: Error,
    pub source_work: Option<SourceWorkState>,
}

impl FleetMetadataFailure {
    pub fn not_started(error: Error) -> Self {
        Self { error, source_work: Some(SourceWorkState::NotStarted) }
    }

    pub fn quiescent(error: Error) -> Self {
        Self { error, source_work: Some(SourceWorkState::Quiescent) }
    }
}

impl From<Error> for FleetMetadataFailure {
    fn from(error: Error) -> Self {
        Self { error, source_work: None }
    }
}

pub type FleetMetadataResult<T> = Result<T, FleetMetadataFailure>;

#[async_trait]
pub trait FleetBackend<D: CaptureFileDomain<Request: Send>>: Send + Sync {
    /// Validate saved metadata without opening a native connection. No interactive authentication fallback is allowed.
    fn validate_target(&self, connection: &str) -> Result<()>;
    /// Read the selected provider's declarations without credentials, provider construction or native work.
    /// An empty catalog is explicitly undeclared; it never inherits another provider's native recipes.
    fn telemetry_recipes(&self, _connection: &str) -> Result<Vec<RecipeDescriptor>> {
        Ok(Vec::new())
    }
    /// What a case with this trigger asks, as the engine declares it. The collector asks nothing else.
    fn asks(&self, _connection: &str, _trigger: Trigger) -> Result<Asks> {
        Ok(Asks::Nothing { reason: "This host declares nothing." })
    }
    /// Fingerprint saved source-routing metadata only; never resolve credentials or open a provider.
    fn route_revision(&self, _connection: &str) -> Result<Option<String>> {
        Ok(None)
    }
    /// The identity of the saved connection behind this name, which every capture over it is sealed with. None only if
    /// the host keeps no such identities.
    fn saved_connection(&self, connection: &str) -> Result<Option<String>>;
    /// A host may retain the caller-selected ceiling for a separately admitted follow-up. The completed
    /// baseline's own source envelope stays unchanged. None preserves the existing explicit schedule limit.
    fn investigation_budget(
        &self,
        _connection: &str,
        _subject: &CollectionSubject,
        _baseline: TelemetryCollection,
    ) -> Result<Option<CollectionBudget>> {
        Ok(None)
    }
    /// Identify the selected source's qualification authority without resolving credentials or opening it.
    fn qualification_component(&self, _connection: &str) -> Result<Option<culprit_model::ComponentVersion>> {
        Ok(None)
    }
    /// Interpret an independently authenticated cost artifact. A structural receipt alone grants no permission.
    fn verify_builtin_safety(&self, _connection: &str, _policy: &BuiltinRecipeSafety) -> Result<bool> {
        Ok(false)
    }
    fn verify_cost(
        &self,
        _connection: &str,
        _receipt: &RecipeCostReceipt,
        _source: &D::Description,
        _record: &culprit_protocol::ExportedRecord<D::Row>,
    ) -> Result<bool> {
        Ok(false)
    }
    /// Own the entire native lifecycle and report cancellation uncertainty through CollectionStop.
    async fn discover(
        &self,
        connection: &str,
        request: &IntervalDiscoveryRequest,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<IntervalDiscoveryPage>;
    async fn definitions(
        &self,
        _connection: &str,
        _request: &culprit_protocol::query_definitions::hydration::BodyRequest,
        _admission: FleetSourceAdmission<'_>,
    ) -> FleetMetadataResult<culprit_protocol::query_definitions::hydration::BodyBatch> {
        Err(FleetMetadataFailure::not_started(culprit_protocol::CollectionStop::SourceUnavailable.error()))
    }
    /// Every read that may still run on its server, from the records written before each one started. The queue
    /// keeps `captures` for the same answer. What this leaves out has ended, and its server may be read again.
    async fn unsettled_reads(&self, captures: &[UnsettledCapture]) -> Result<UnsettledReads>;
    /// Ask the server whether one of these reads has ended, over connections of its own and while other servers are read.
    /// `Ended` also clears its record. There is no error: whatever goes wrong is a reason not to know, and no reason to
    /// stop the other servers.
    async fn check_lost_read(&self, observation_id: &str) -> ReadEnd;
    /// The server has ended this read by its own time limit, so its record needn't name it any more. `false` if the
    /// record says something else about these sessions by now, or can't be written.
    async fn end_lost_read(&self, observation_id: &str, sessions: &RecordedSessions) -> bool;
    /// Reuse the same source admission, authentication, cancellation and outbox path as interactive collection.
    async fn capture(
        &self,
        connection: &str,
        request: D::Request,
        outbox: &mut Outbox,
        cancellation: &CancellationToken,
        admission: FleetSourceAdmission<'_>,
    ) -> FleetCaptureOutcome<D>;
}

pub struct FleetRunner<'a> {
    backend: &'a dyn FleetBackend<BuiltinCaptureFiles>,
    journal: &'a FleetJournal,
    storage: CaptureStorage<'a, NativeRange>,
    scheduler: Scheduler,
    started: tokio::time::Instant,
    initialized: bool,
    stopped: bool,
    diagnostics: Arc<crate::collector::diagnostics::DiagnosticPolicies>,
    investigations: investigations::Investigations,
    holds: holds::Holds,
    between: between::Between,
    retention: expiring::Retention,
    unobserved: unobserved::Unobserved,
    resting: resting::RestingPools,
    declared: declared::Declared,
    /// By connection, what is wrong with it. Each is named once, and once more when it can be used.
    unusable: BTreeMap<String, String>,
}
impl<'a> FleetRunner<'a> {
    pub fn new(
        backend: &'a dyn FleetBackend<BuiltinCaptureFiles>,
        inventory: &FleetInventory,
        shard: &str,
        journal: &'a FleetJournal,
        outbox: &'a mut Outbox,
    ) -> Result<Self> {
        let mut scheduler = Scheduler::new(inventory, shard)?;
        let connections = inventory.targets.iter().filter(|target| target.shard == shard);
        let connections = connections.map(|target| target.connection.as_str()).collect::<BTreeSet<_>>();
        journal.validate_assignment(inventory, shard)?;
        let refusal = |connection: &&str| Some((connection.to_string(), backend.validate_target(connection).err()?));
        let mut unusable = connections.iter().filter_map(refusal).collect::<BTreeMap<_, _>>();
        // The backend refuses each of their reads before it starts. Without any other connection there is nothing to do.
        if let Some((_, error)) = unusable.first_key_value().filter(|_| unusable.len() == connections.len()) {
            return Err(error.clone());
        }
        let mut diagnostics = crate::collector::diagnostics::DiagnosticPolicies::from_inventory(inventory, shard)?;
        let mut declared = declared::Declared::default();
        for connection in &connections {
            if unusable.contains_key(*connection) {
                continue;
            }
            // What is wrong with the reads of one engine costs only its connections. Only one whose polls can raise
            // questions needs the list.
            if let Err(error) = declared.ask(backend, connection, &mut diagnostics)
                && diagnostics.connections().contains(connection)
            {
                unusable.insert((*connection).to_owned(), error);
            }
        }
        declared.tell_uses(&mut scheduler)?;
        outbox.records().reads_connections(connections.len() - unusable.len());
        Ok(Self {
            backend,
            journal,
            storage: CaptureStorage::local(outbox),
            scheduler,
            started: tokio::time::Instant::now(),
            initialized: false,
            stopped: false,
            diagnostics: Arc::new(diagnostics),
            investigations: investigations::Investigations::new(inventory, shard),
            holds: holds::Holds::default(),
            between: between::Between::default(),
            retention: expiring::Retention::default(),
            unobserved: unobserved::Unobserved::default(),
            resting: resting::RestingPools::default(),
            declared,
            unusable: unusable.into_iter().map(|(connection, error)| (connection, error.message)).collect(),
        })
    }
    pub fn with_recovery(
        mut self,
        recovery: &'a dyn crate::collector::delivery::recovery::RecoveryStore<NativeRange>,
    ) -> Result<Self> {
        self.storage.recovery = Some(recovery);
        self.storage.validate()?;
        Ok(self)
    }
    pub async fn run(
        &mut self,
        cancellation: &CancellationToken,
        max_work: Option<u32>,
        report: impl FnMut(&FleetCollectionEvent) -> Result<()>,
    ) -> Result<FleetSummary> {
        self.run_reporting(cancellation, max_work, |_| Ok(()), |_| Ok(()), report).await.map_err(Error::from)
    }

    pub async fn run_reporting(
        &mut self,
        cancellation: &CancellationToken,
        max_work: Option<u32>,
        planned: impl FnMut(PlannedWait<'_>) -> Result<()>,
        notice: impl FnMut(&SourceNotice) -> Result<()>,
        report: impl FnMut(&FleetCollectionEvent) -> Result<()>,
    ) -> Result<FleetSummary, Ended> {
        self.storage.validate().map_err(Ended::at_start)?;
        if max_work == Some(0) || self.stopped {
            return Err(Ended::at_start(locate_error!(admission_state::state_failed())));
        }
        let asker = self.holds.begin(self.backend);
        let result = asker.beside(boxed(|| self.run_ready(cancellation, max_work, planned, notice, report))).await;
        if result.is_err() {
            self.stopped = true;
        }
        result
    }
    async fn initialize(
        &mut self,
        is_service: bool,
        restored_retry: impl FnMut(FleetScheduleRetry<'_>) -> Result<()>,
    ) -> Result<(), Ended> {
        if self.initialized {
            return Ok(());
        }
        self.resume(restored_retry).await.map_err(Ended::unrecorded)?;
        let expires = self.restore_retention().await;
        self.storage.outbox.records().turn(Stage::Schedule, is_service, expires).await?;
        self.holds.remember_left(self.journal).await.map_err(Ended::unconfirmed)?;
        self.holds.look_again(self.journal, &self.scheduler).await.map_err(Ended::unconfirmed)?;
        self.plan_room().await.map_err(Ended::at_start)?;
        let owned =
            investigations::Investigations::owned_questions(self.journal, &mut self.storage, &self.scheduler).await;
        let owned = self.unless_full(owned.map(drop));
        // What is left over is cleared away with the next upkeep.
        self.storage.outbox.records().turn(Stage::Upkeep, is_service, owned).await?;
        self.initialized = true;
        Ok(())
    }
    /// The schedule goes on where the last process left it.
    async fn resume(&mut self, restored_retry: impl FnMut(FleetScheduleRetry<'_>) -> Result<()>) -> Result<()> {
        let now = self.started.elapsed();
        let wall = culprit_collector::clock::now();
        match self.journal.scheduler().await? {
            Some(state) => {
                self.scheduler.restore(state, now, wall)?;
                if let Some(checkpoint) = self.scheduler.resumed_admission_checkpoint(now, wall)? {
                    let clock = self.journal.update_scheduler(checkpoint).await?;
                    self.scheduler.persisted(clock)?;
                }
                self.scheduler.visit_restored_retries(self.started.elapsed(), restored_retry)?;
            }
            None => {
                let state = self.scheduler.initial_state(now, wall)?;
                let clock = self.journal.initialize_scheduler(state).await?;
                self.scheduler.persisted(clock)?;
            }
        }
        Ok(())
    }
    async fn save_completion(&mut self) -> Result<()> {
        let checkpoint =
            self.scheduler.completion_checkpoint(self.started.elapsed(), culprit_collector::clock::now())?;
        let clock = self.journal.update_scheduler(checkpoint).await?;
        self.scheduler.persisted(clock)
    }
    async fn run_ready(
        &mut self,
        cancellation: &CancellationToken,
        max_work: Option<u32>,
        mut planned: impl FnMut(PlannedWait<'_>) -> Result<()>,
        mut notice: impl FnMut(&SourceNotice) -> Result<()>,
        mut report: impl FnMut(&FleetCollectionEvent) -> Result<()>,
    ) -> Result<FleetSummary, Ended> {
        let is_service = max_work.is_none();
        // A service goes on if nobody can be told.
        let told = |result: Result<()>| Ended::unless_service(is_service, &result);
        let mut summary = FleetSummary::default();
        if cancellation.is_cancelled() {
            return Ok(summary);
        }
        if !self.initialized {
            for (connection, cause) in self.unusable.clone() {
                told(notice(&SourceNotice::Unusable { connection, cause }))?;
            }
        }
        boxed(|| self.initialize(is_service, |retry| planned(PlannedWait::Retry(retry)))).await?;
        self.check_holds(max_work, None, &mut notice).await?;
        self.look_again();
        let mut freed = self.storage.outbox.room_freed();
        let has_enough = |attempts, scheduler: &Scheduler| {
            max_work.is_some_and(|limit| attempts >= limit || scheduler.is_nothing_offered())
        };
        while !cancellation.is_cancelled() && !has_enough(summary.attempts, &self.scheduler) {
            // Room freed from here on wakes whatever this turn has to leave waiting.
            freed.mark_unchanged();
            if self.holds.is_due(self.started.elapsed()) {
                self.check_holds(max_work, None, &mut notice).await?;
            }
            let turn = self.look_for_room().await;
            let records = self.storage.outbox.records().clone();
            let turn = records.turn(Stage::Schedule, is_service, turn).await?.unwrap_or_else(room::Turn::unknown);
            if let Some(piece) = self.next_piece(&turn) {
                boxed(|| self.do_piece(piece, is_service, cancellation)).await?;
                continue;
            }
            let next = self.take_work(&turn, self.started.elapsed()).map_err(Ended::unrecorded)?;
            // Asking for the delay may refuse a read that has only just come due.
            let delay = next.is_none().then(|| self.next_delay(&turn));
            let read_waits = turn.refusal().is_some_and(|error| self.storage.outbox.refused_for_room(error));
            if next.is_some() && turn.refused_nobody() {
                self.storage.outbox.has_room();
            }
            let Some(job) = next else {
                let waits = self.between.is_full || read_waits;
                let delay = delay.unwrap_or_default();
                let delay = self.between.wait(self.started.elapsed()).map_or(delay, |piece| piece.min(delay));
                // Work that is due and still isn't taken is no decision to wait.
                if !delay.is_zero() {
                    told(planned(PlannedWait::Turn(delay)))?;
                }
                wait(cancellation, delay, waits.then_some(&mut freed), self.holds.answered()).await;
                self.look_again();
                continue;
            };
            if cancellation.is_cancelled() {
                let outcome = match &job {
                    Work::Scheduled(_) => scheduler::Outcome::NotStarted,
                    Work::Focused(_) => scheduler::Outcome::FocusedRetry {
                        reason: scheduler::FocusRetry::NotStarted,
                        attempt: None,
                        source_work: SourceWorkState::NotStarted,
                    },
                };
                self.scheduler.finish(self.started.elapsed(), outcome).map_err(Ended::unrecorded)?;
                boxed(|| self.save_completion()).await.map_err(Ended::unrecorded)?;
                break;
            }
            let maintain_investigations = matches!(&job, Work::Focused(_))
                || matches!(&job, Work::Scheduled(job)
                    if investigations::is_baseline(job));
            let waiting = match &job {
                Work::Focused(job) => self.scheduler.first_question_since(&job.key).map(|seen| (&job.key, seen)),
                Work::Scheduled(_) => None,
            };
            let (started, selected) = (culprit_collector::clock::now(), tokio::time::Instant::now());
            let mut times = work::Times {
                rested: self.scheduler.rested(),
                waited: self.scheduler.waited(),
                analysis: self.between.spent(),
                selected,
                stages: Default::default(),
            };
            let read = boxed(|| self.execute_work(&job, &mut times.stages, is_service, cancellation)).await?;
            // The receipt of this read never found room. A saved admission stands, as after a crash.
            let Some(mut result) = read else { break };
            let finished = self.started.elapsed();
            let settled = CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed) != result.event.status;
            // After contact was lost, or without a receipt, a new hold decides. A read that was never sent says nothing about
            // its server.
            let decides = settled && result.doubt.is_none() && !result.outcome.sent_nothing();
            self.unobserved.heard(&job, &result, finished).map_err(Ended::unrecorded)?;
            let load = result.load_check();
            let went_anyway = self.scheduler.when_busy() == WhenBusy::GoesAnyway;
            let is_large_list = matches!(result.outcome, scheduler::Outcome::LargeList);
            self.scheduler.settle(finished, result.outcome, result.cost, &load).map_err(Ended::unrecorded)?;
            if let (Work::Scheduled(job), Some(source)) = (&job, &result.source) {
                let started = source.partition.native_epoch().map(str::to_owned);
                let writable = source.observation.activity().and_then(|poll| poll.database_writable);
                self.scheduler.answered_by(job, scheduler::AnsweredBy { started, writable });
            }
            let paused = decides.then(|| {
                let complete = result.event.status == CollectionStatus::Complete;
                self.holds.tried(&mut self.scheduler, &result.event.connection, complete, finished)
            });
            let is_complete = result.event.status == CollectionStatus::Complete;
            result.event.past_load = is_complete && went_anyway && self.scheduler.is_still_busy();
            // A question that the source never got is still the first one.
            result.event.followup_delay_ms = waiting
                .filter(|(key, _)| self.scheduler.first_question_since(key).is_none())
                .map(|(_, seen)| (started - seen).num_milliseconds().max(0).unsigned_abs())
                .map(|milliseconds| milliseconds.saturating_add(work::millis(times.until_dispatch())));
            // A refused follow-up says itself how long it rests.
            let waits = settled && result.event.refused_followup.is_none() && result.changed.is_none();
            let comes_later = is_large_list || result.event.not_set_up().is_some();
            if waits && (comes_later || result.event.status != CollectionStatus::Complete) {
                // Without a wait of its own it goes on as soon as the queue has room, which no time can tell.
                result.event.next_allowed_seconds = self.scheduler.rest(finished).filter(|seconds| *seconds > 0);
            }
            boxed(|| self.save_completion()).await.map_err(Ended::unrecorded)?;
            result.event.times = times.until_now();
            let usable = records.turn(Stage::Schedule, is_service, self.ask_again(&job)).await?;
            if let Some(connection) = usable.flatten() {
                told(notice(&SourceNotice::Usable { connection }))?;
            }
            let noted = self.note_what_is_read(&job).await;
            records.turn(Stage::Schedule, is_service, noted).await?;
            let noted = self.tell_resting_pools().await;
            records.turn(Stage::Schedule, is_service, noted).await?;
            told(report(&result.event))?;
            self.look_again();
            let now = self.started.elapsed();
            if maintain_investigations {
                self.between.open(between::Piece::Upkeep, now);
            }
            let answered = result.event.status == CollectionStatus::Complete;
            // The answer to one question may raise the next, and a refused one makes room for it.
            let raises = match &job {
                Work::Scheduled(job) if matches!(job.schedule.collection, ScheduledCollection::Activity { .. }) => {
                    answered.then_some(&job.target)
                }
                Work::Scheduled(_) => None,
                Work::Focused(job) => (answered || result.event.refused_followup.is_some()).then_some(&job.target),
            };
            if let Some(target) = raises {
                self.between.follow(target, now);
            }
            summary.attempts = summary.attempts.saturating_add(1);
            if result.event.status == CollectionStatus::Complete {
                summary.complete += 1;
            } else {
                summary.incomplete += 1;
            }
            if let Some(paused) = paused.flatten() {
                told(notice(&paused))?;
            }
            if !settled || result.doubt.is_some() {
                self.check_holds(max_work, Some(&result.event.connection), &mut notice).await?;
            }
            if let Some(database) = result.changed {
                self.investigations.forget_route(&database.target);
                let now = self.started.elapsed();
                let held = self.holds.hold_database(self.journal, &mut self.scheduler, *database, now).await;
                told(notice(&held.map_err(Ended::unconfirmed)?))?;
            }
            if result.needs_recovery {
                // Otherwise nobody could save a read before the next start. What it finds is told like any other loss.
                let recovered = self.storage.outbox.recover().await;
                records.turn(Stage::Schedule, is_service, recovered).await?;
            }
            if let Some(error) = result.refused {
                self.storage.outbox.refused_for_room(&error);
                // Another writer took the room between the look and the read, so the next look will tell. Without
                // an archive nothing makes room, and trying again at once would not help.
                let pause = if self.storage.recovery.is_some() { room::RETRY } else { room::WITHOUT_ARCHIVE };
                wait(cancellation, pause, Some(&mut freed), std::future::pending()).await;
            }
        }
        if max_work.is_some() {
            boxed(|| self.do_the_rest(is_service, cancellation)).await?;
        }
        if max_work.is_some() && !cancellation.is_cancelled() && !self.holds.is_empty() {
            return Err(Ended::unconfirmed(locate_error!(self.holds.unsettled())));
        }
        Ok(summary)
    }
    fn next_delay(&self, turn: &room::Turn) -> Duration {
        let now = self.started.elapsed();
        let delay =
            self.scheduler.wait_fitting(now, |job| self.investigations.route_available(job), |due| turn.fits(due));
        self.holds.wait(now).map_or(delay, |check| check.min(delay))
    }
    fn take_work(&mut self, turn: &room::Turn, now: Duration) -> Result<Option<Work>> {
        self.scheduler.take_fitting(now, |job| self.investigations.route_available(job), |due| turn.fits(due))
    }
    /// A run with a fixed amount of work goes on while any group can be read, and doesn't wait for long after that.
    async fn check_holds(
        &mut self,
        max_work: Option<u32>,
        lost: Option<&str>,
        notice: &mut impl FnMut(&SourceNotice) -> Result<()>,
    ) -> Result<(), Ended> {
        let told = |result: Result<()>| Ended::unless_service(max_work.is_none(), &result);
        let now = self.started.elapsed();
        self.holds.hear(now);
        self.holds.ask(now);
        self.holds.end_by_time(self.backend, now).await;
        let (journal, outbox) = (self.journal, &mut *self.storage.outbox);
        let checked = self.holds.check(self.backend, journal, outbox, &mut self.scheduler, lost, now).await;
        for change in checked.map_err(Ended::unconfirmed)? {
            told(notice(&change))?;
        }
        let accepted = self.holds.start_accepted(self.journal, &mut self.scheduler).await;
        for change in accepted.map_err(Ended::unconfirmed)? {
            told(notice(&change))?;
        }
        if max_work.is_some() && self.scheduler.is_all_held() && self.holds.has_waited_enough(now) {
            return Err(Ended::unconfirmed(locate_error!(self.holds.unsettled())));
        }
        Ok(())
    }

    /// None when the run was cancelled before the receipt of this read found room. What else goes wrong costs this read:
    /// its schedule or its question comes back, and rests longer each time.
    async fn execute_work(
        &mut self,
        job: &Work,
        stages: &mut admission::Stages,
        is_service: bool,
        cancellation: &CancellationToken,
    ) -> Result<Option<work::WorkResult>, Ended> {
        let backend =
            admission::AdmittedBackend::waiting(self.backend, &mut self.scheduler, self.journal, self.started);
        // Discovery retains native ownership until its bounded completion; capture has its own cancellation owner.
        let result = match job {
            Work::Scheduled(job) => {
                let now = culprit_collector::clock::now();
                let read =
                    boxed(|| work::execute(&backend, self.journal, &mut self.storage, job, cancellation, now)).await;
                match read {
                    Ok(result) => self
                        .investigations
                        .completed_baseline(job, &result, backend.used_route_revision(), self.storage.outbox)
                        .await
                        .map(|()| result),
                    Err(error) => Err(error),
                }
            }
            Work::Focused(job) => {
                let (owner, journal, storage) = (&self.investigations, self.journal, &mut self.storage);
                let asked = boxed(|| owner.execute(self.backend, &backend, journal, storage, job, cancellation)).await;
                match asked {
                    Ok(mut result) => {
                        let now = self.started.elapsed();
                        let completed = self.investigations.completed_focus(self.journal, job, &mut result, now).await;
                        completed.map(|()| result)
                    }
                    Err(error) => Err(error),
                }
            }
        };
        *stages = backend.stages();
        if let Some(error) = backend.failure() {
            return Err(Ended::unrecorded(error));
        }
        let error = match result {
            Ok(result) => return Ok(Some(result)),
            Err(error) => error,
        };
        let has_no_room = OutboxProblem::refused_for_room(&error);
        if has_no_room && cancellation.is_cancelled() {
            return Ok(None);
        }
        let source_work = backend.source_work();
        let comes_back = has_no_room && matches!(job, Work::Focused(_)) && source_work == SourceWorkState::NotStarted;
        if !is_service && !comes_back {
            return Err(Ended::at_start(error));
        }
        // An error that ends the collector comes back from here. A read that may still run is held first.
        let failed = match job {
            Work::Scheduled(job) => work::failure(job, FleetWork::Capture, error, source_work),
            Work::Focused(job) => investigations::failed(job, error, None, source_work),
        };
        let failed = failed.map_err(Ended::unrecorded)?;
        Ok(Some(work::WorkResult { cost: backend.cost(), ..failed }))
    }
    /// Whether another input of this kind may be left, and whether the queue has no room for a diagnosis. Then the input
    /// stays pending.
    async fn analyze_next(&mut self, inputs: Inputs, cancellation: &CancellationToken) -> Result<(bool, bool)> {
        Arc::make_mut(&mut self.diagnostics).set_crowded(&self.investigations.crowded(self.backend, &self.scheduler)?);
        let analyzed = crate::collector::diagnostics::analyze_next(
            self.storage.outbox,
            &self.diagnostics,
            cancellation,
            inputs,
            self.storage.recovery,
        )
        .await;
        let more = *analyzed.as_ref().unwrap_or(&true);
        Ok((more, self.unless_full(analyzed.map(drop))?))
    }
    /// Whether another hour of a query history may wait, and whether the queue has no room for what this one changes.
    /// Then it stays. First come the incidents that an hour opens and ends, then those that it says more about.
    async fn follow_hour(&mut self) -> Result<(bool, bool)> {
        let mut followed = crate::collector::diagnostics::follow_hour(self.storage.outbox, &self.diagnostics).await;
        if matches!(followed, Ok(false)) {
            followed = crate::collector::diagnostics::compare_later_read(self.storage.outbox, &self.diagnostics).await;
        }
        let more = *followed.as_ref().unwrap_or(&true);
        Ok((more, self.unless_full(followed.map(drop))?))
    }
    async fn follow_read(&mut self, target: &str, cancellation: &CancellationToken) -> Result<bool> {
        let owners = investigations::QueueOwners {
            backend: self.backend,
            journal: self.journal,
            storage: &mut self.storage,
            scheduler: &mut self.scheduler,
        };
        let planned = self.investigations.follow_read(owners, self.started, target, cancellation).await;
        self.unless_full(planned)
    }
    async fn search(&mut self, cancellation: &CancellationToken) -> Result<bool> {
        let prepared = self
            .investigations
            .prepare(self.backend, self.journal, &mut self.storage, &mut self.scheduler, self.started, cancellation)
            .await;
        self.unless_full(prepared.map(drop))
    }
    /// A full queue skips the rest of this round. Parents it already pinned are released by a later one.
    async fn reconcile(&mut self, cancellation: &CancellationToken) -> Result<bool> {
        let reconciled = self
            .investigations
            .reconcile(self.backend, self.journal, &mut self.storage, &mut self.scheduler, self.started, cancellation)
            .await;
        self.unless_full(reconciled)
    }
    /// Only a recovery store has an archive beside this fleet that can make room, so without one the caller is told.
    fn unless_full(&self, result: Result<()>) -> Result<bool> {
        match result {
            Err(error) if self.storage.recovery.is_some() && self.storage.outbox.refused_for_room(&error) => Ok(true),
            result => result.map(|()| false),
        }
    }
}
/// Work that a full queue refused resumes as soon as there is room again.
async fn wait(
    cancellation: &CancellationToken,
    delay: Duration,
    freed: Option<&mut watch::Receiver<()>>,
    answered: impl Future<Output = ()>,
) {
    let room = async {
        match freed {
            Some(freed) => _ = freed.changed().await,
            None => std::future::pending().await,
        }
    };
    tokio::select! {biased; _=cancellation.cancelled()=>{}, _=room=>{}, _=answered=>{}, _=tokio::time::sleep(delay)=>{}}
}

#[cfg(test)]
mod tests;
