//! Parent evidence is pinned before canonical enrollment; journal acknowledgement precedes pin release.

use super::evidence::resolve_question;
use super::refusals::without_answer;
use super::round_time::{Round, RoundTime};
use super::*;
use crate::collector::delivery::recovery::is_unusable;
use crate::collector::diagnostics::{
    Judged, Rejected, check_archive_answers, defer_question, lose_question, read_recovery, record_investigation,
};
use crate::collector::fleet::FleetBackend;
use crate::collector::fleet::FleetJournal;
use crate::collector::fleet::admission_state::FocusStatus;
use crate::collector::fleet::admission_state::state_failed;
use crate::collector::fleet::schedule::Scheduler;
use crate::collector::fleet::scheduler::{FocusEnrollment, FocusedRuntimeState};
use crate::collector::fleet::storage::CaptureStorage;
use crate::collector::outbox::{DiagnosticInputState, Outbox, UnusableAnswer, is_missing};
use culprit_collector::failing::{Failed, Fate, Stage, is_its_own, rule_of};
use culprit_model::error_detail::DeliveryProblem;
use culprit_model::{Error, locate_error};
use culprit_protocol::{
    DiagnosticCaptureRef, RestingPool, SourceWorkState,
    collector_fleet::{DiagnosticAnalysisIssue, DiagnosticAttemptReceipt},
};
use std::{collections::BTreeSet, sync::Arc, time::Duration};
use tokio_util::sync::CancellationToken;

const MAX_MAINTENANCE_JOBS: usize = 8;
const RECEIPT_SCAN_CADENCE: Duration = Duration::from_secs(60);

#[derive(Default)]
pub(super) struct Maintenance {
    after: Option<String>,
    receipts: Option<BTreeSet<String>>,
    next_receipt_scan: Duration,
    time: Arc<RoundTime>,
    /// The pools that rest because two of their databases gave no answer.
    resting: Vec<RestingPool>,
    /// So many questions still have to be looked at, because one of them may wait for such a pool.
    untold: usize,
}

pub struct QueueOwners<'a, 'storage> {
    pub backend: &'a dyn FleetBackend<BuiltinCaptureFiles>,
    pub journal: &'a FleetJournal,
    pub storage: &'a mut CaptureStorage<'storage, NativeRange>,
    pub scheduler: &'a mut Scheduler,
}

impl Investigations {
    pub async fn prepare(
        &mut self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        journal: &FleetJournal,
        storage: &mut CaptureStorage<'_, NativeRange>,
        scheduler: &mut Scheduler,
        started: tokio::time::Instant,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        let now = started.elapsed();
        self.bindings.refusals.end_rests(now);
        let round = self.bindings.search_time.begin(scheduler.leaves(now));
        let questions =
            planning::Questions::new(backend, journal, storage.recovery, &self.targets, &self.bindings, &round, now);
        let prepared = planning::prepare(questions, storage.outbox, cancellation).await;
        let enqueued = match prepared {
            Ok(prepared) => self.enqueue(prepared, journal, storage, scheduler, started, cancellation).await,
            Err(error) => Err(error),
        };
        storage.outbox.finish_step(enqueued).await
    }

    /// A wait that a poll or a follow-up saw can be over in seconds, and a busy fleet may have no idle round for a long
    /// time. So the read's own database is planned before all others.
    pub async fn follow_read(
        &mut self,
        mut owners: QueueOwners<'_, '_>,
        started: tokio::time::Instant,
        target: &str,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        if cancellation.is_cancelled() {
            return Ok(());
        }
        self.bindings.refusals.end_rests(started.elapsed());
        let time = &self.bindings.planning_time;
        let round = time.begin(owners.scheduler.leaves(started.elapsed()));
        let work = Box::pin(self.plan_database(&mut owners, started, target, &round));
        let prepared = time.run(&round, cancellation, work).await;
        let QueueOwners { journal, storage, scheduler, .. } = owners;
        let enqueued = match prepared {
            Ok(prepared) => self.enqueue(prepared, journal, storage, scheduler, started, cancellation).await,
            Err(error) => Err(error),
        };
        storage.outbox.finish_step(enqueued).await.map(drop)
    }

    async fn plan_database(
        &self,
        owners: &mut QueueOwners<'_, '_>,
        started: tokio::time::Instant,
        target: &str,
        round: &Round,
    ) -> Result<Vec<planning::PreparedInvestigation>> {
        let (Some(target), Some(binding)) =
            (self.targets.iter().find(|configured| configured.id == target), self.bindings.get(target))
        else {
            return Ok(Vec::new());
        };
        let outbox = &mut *owners.storage.outbox;
        let checkpoint = outbox.diagnostic_checkpoint(&binding.source.target, DIAGNOSTIC_CONTROLLER_VERSION).await?;
        let Some(checkpoint) = checkpoint else { return Ok(Vec::new()) };
        let records = owners.storage.outbox.records().clone();
        let mut queued = BTreeSet::new();
        for intent in owners.journal.focused_intents().await? {
            let key = intent.key()?;
            let state = owners.scheduler.focused_state(&key).ok_or_else(|| locate_error!(state_failed()))?;
            if state.status.is_completed() {
                continue;
            }
            let episode = checkpoint.episodes.iter().find(|episode| episode.id == intent.episode_id);
            // Only what still owes something stays in the checkpoint. The poll saw the others end. A question that the
            // server refuses, whose last try failed, or that had its one chance makes room for the next one of its incident.
            let over = state.job.target == target.id
                && (self.bindings.refusal(&state.job).is_some()
                    || self.why_not_again(owners.backend, owners.journal, &intent, &state, episode).await?.is_some()
                    || held_back(owners.storage.outbox, &intent, &state.job)?.is_some()
                    || intent.focus.activity_participant().is_some() && episode.is_none());
            let may_go = !round.stopped.is_cancelled() && !records.waits(Stage::AskedQuestions, &key);
            let has_left = if over && is_idle(&state) && may_go {
                let cancelled = self.cancel_stale(owners, started, round, &intent, &state.job).await;
                self.costs_only_itself(owners, started, &intent, cancelled).await?
            } else {
                false
            };
            if has_left {
                round.finished_one();
            } else {
                queued.insert(intent.episode_id);
            }
        }
        let targets = std::slice::from_ref(target);
        let recovery = owners.storage.recovery;
        let now = started.elapsed();
        let questions =
            planning::Questions::new(owners.backend, owners.journal, recovery, targets, &self.bindings, round, now);
        planning::after_read(questions, owners.storage.outbox, &checkpoint, &queued).await
    }

    async fn enqueue(
        &self,
        prepared: Vec<planning::PreparedInvestigation>,
        journal: &FleetJournal,
        storage: &mut CaptureStorage<'_, NativeRange>,
        scheduler: &mut Scheduler,
        started: tokio::time::Instant,
        cancellation: &CancellationToken,
    ) -> Result<bool> {
        let mut enqueued = false;
        for candidate in prepared {
            if cancellation.is_cancelled() {
                break;
            }
            let key = candidate.intent.key()?;
            if self
                .bindings
                .get(&candidate.job.target)
                .is_none_or(|binding| binding.revision != candidate.route_revision)
            {
                continue;
            }
            debug_assert_eq!(candidate.piece, planning::saved_piece(&candidate.job.target, &candidate.intent)?);
            if let Err(broken) = storage.outbox.pin_investigation_parent(&candidate.intent).await? {
                let tried = planning::Tried {
                    piece: &candidate.piece,
                    connection: &candidate.job.connection,
                    server: &candidate.intent.qualification.scope().target(),
                    incident: &candidate.intent.episode_id,
                };
                let over = tried.failed(storage.outbox, Rejected::Rule(broken)).await?;
                if let (Some(issue), Some(note)) = (over, &candidate.note) {
                    note.say(storage.outbox, issue).await?;
                }
                continue;
            }
            match scheduler.enqueue_focus(candidate.job, started.elapsed(), culprit_collector::clock::now())? {
                FocusEnrollment::Enqueued(update) => {
                    let clock = journal.enqueue_focused(candidate.intent, *update).await?;
                    scheduler.persisted(clock)?;
                    storage.outbox.records().stage_works(Stage::Questions).await?;
                    enqueued = true;
                    if let Some(note) = &candidate.note {
                        note.say(storage.outbox, DiagnosticAnalysisIssue::Queued).await?;
                    }
                }
                FocusEnrollment::Existing { key: existing } if existing == key => {}
                FocusEnrollment::Capacity => {
                    if let Some(note) = &candidate.note {
                        note.say(storage.outbox, DiagnosticAnalysisIssue::Capacity).await?;
                    }
                    storage.outbox.release_investigation_parent(&key).await?;
                }
                FocusEnrollment::Existing { .. } => {
                    storage.outbox.release_investigation_parent(&key).await?;
                }
            }
        }
        Ok(enqueued)
    }

    /// The connections whose follow-ups don't fit between the polls.
    pub fn crowded(
        &self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        scheduler: &Scheduler,
    ) -> Result<BTreeSet<String>> {
        let mut crowded = BTreeSet::new();
        for target in &self.targets {
            let Some(binding) = self.bindings.get(&target.id) else { continue };
            if binding.usable_budget(backend, target)?.is_some_and(|budget| !scheduler.leaves_gap(&budget)) {
                crowded.insert(target.connection.clone());
            }
        }
        Ok(crowded)
    }

    /// The questions of the journal, if the scheduler has the same ones. A crash between pin and enrollment leaves only a
    /// safe orphan. It reads no evidence, so a start can do it before the first poll.
    pub async fn owned_questions(
        journal: &FleetJournal,
        storage: &mut CaptureStorage<'_, NativeRange>,
        scheduler: &Scheduler,
    ) -> Result<Vec<DiagnosticInvestigationIntent>> {
        let intents = journal.focused_intents().await?;
        let keys = intents.iter().map(DiagnosticInvestigationIntent::key).collect::<Result<BTreeSet<_>>>()?;
        if scheduler.focused_keys().into_iter().collect::<BTreeSet<_>>() != keys {
            return Err(locate_error!(state_failed()));
        }
        for key in storage.outbox.investigation_parent_keys().await? {
            if !keys.contains(&key) {
                storage.outbox.release_investigation_parent(&key).await?;
            }
        }
        Ok(intents)
    }

    /// Whether there is a question that may wait for one of these pools. Its incident says so after the next rounds.
    pub fn wait_for_pools(&mut self, pools: &[RestingPool], questions: usize) -> bool {
        self.maintenance.resting = pools.to_vec();
        self.maintenance.untold = if pools.is_empty() { 0 } else { questions };
        self.has_more_to_tell()
    }

    pub fn has_more_to_tell(&self) -> bool {
        self.maintenance.untold > 0
    }

    /// Clears away what answered questions leave behind, and questions that nobody needs any more.
    pub async fn reconcile(
        &mut self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        journal: &FleetJournal,
        storage: &mut CaptureStorage<'_, NativeRange>,
        scheduler: &mut Scheduler,
        started: tokio::time::Instant,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let intents = Self::owned_questions(journal, storage, scheduler).await?;
        if cancellation.is_cancelled() {
            return Ok(());
        }
        let time = self.maintenance.time.clone();
        let round = time.begin(scheduler.leaves(started.elapsed()));
        let mut owners = QueueOwners { backend, journal, storage, scheduler };
        let work = Box::pin(self.maintain(&mut owners, started, &round, intents));
        let maintained = time.run(&round, cancellation, work).await;
        owners.storage.outbox.finish_step(maintained).await
    }

    async fn maintain(
        &mut self,
        owners: &mut QueueOwners<'_, '_>,
        started: tokio::time::Instant,
        round: &Round,
        mut intents: Vec<DiagnosticInvestigationIntent>,
    ) -> Result<()> {
        let cancellation = &round.stopped;
        let records = owners.storage.outbox.records().clone();
        self.maintenance.untold = self.maintenance.untold.saturating_sub(MAX_MAINTENANCE_JOBS);
        intents.retain(|intent| !intent.key().is_ok_and(|key| records.waits(Stage::AskedQuestions, &key)));
        if let Some(after) = &self.maintenance.after {
            let split = intents.partition_point(|intent| intent.key().is_ok_and(|key| key <= *after));
            intents.rotate_left(split);
        }
        for intent in intents.into_iter().take(MAX_MAINTENANCE_JOBS) {
            if cancellation.is_cancelled() {
                return Ok(());
            }
            // A missing artifact cannot monopolize every later metadata pass.
            let before = self.maintenance.after.replace(intent.key()?);
            let maintained = self.maintain_one(owners, started, round, &intent).await;
            self.costs_only_itself(owners, started, &intent, maintained).await?;
            if cancellation.is_cancelled() {
                // The next round begins with it and has more time. Behind a quick one it would never have enough. For the
                // archive no round waits longer, so there the others go first.
                if !round.gave_the_archive_up() {
                    self.maintenance.after = before;
                }
                return Ok(());
            }
            round.finished_one();
        }
        for family in owners.scheduler.focused_family_keys() {
            if cancellation.is_cancelled() {
                return Ok(());
            }
            if let Some(update) =
                owners.scheduler.retire_focused_family(&family, started.elapsed(), culprit_collector::clock::now())?
            {
                let clock = owners.journal.update_scheduler(update).await?;
                owners.scheduler.persisted(clock)?;
            }
        }
        self.prune_receipts(owners.journal, owners.storage.outbox, started.elapsed(), cancellation).await
    }

    async fn maintain_one(
        &self,
        owners: &mut QueueOwners<'_, '_>,
        started: tokio::time::Instant,
        round: &Round,
        intent: &DiagnosticInvestigationIntent,
    ) -> Judged<()> {
        let key = intent.key()?;
        let state = owners.scheduler.focused_state(&key).ok_or_else(|| locate_error!(state_failed()))?;
        if !crate::collector::fleet::schedule::matches_intent(&state.job, intent) {
            return Err(locate_error!(state_failed()).into());
        }
        if let FocusStatus::Completed { result } = &state.status {
            let unused = match self.use_of(owners.storage, intent, &state.job, result, round).await? {
                Use::Unknown => return Ok(()),
                Use::Over => {
                    was_answered(owners.storage.outbox, intent, &state.job).await?;
                    came_too_late(owners.storage.outbox, intent).await?
                }
                Use::Impossible(issue) => Some(issue),
            };
            retire(owners, started, &key, unused).await?;
            return Ok(());
        }
        let has_result = state.status == FocusStatus::Pending
            && matches!(intent.focus, DiagnosticFocus::SourceRead { .. })
            && matches!(state.source_work, SourceWorkState::Quiescent | SourceWorkState::Unconfirmed)
            && self.reconcile_source_read(owners, started, round, intent, &state.job).await?;
        if !has_result && is_idle(&state) && self.bindings.get(&state.job.target).is_some() {
            self.cancel_stale(owners, started, round, intent, &state.job).await?;
        }
        let rest = self.maintenance.resting.iter().find(|pool| pool.pool == state.job.resource);
        let still_waits = owners.scheduler.focused_state(&key).is_some_and(|state| is_idle(&state));
        let rest = rest.map(|RestingPool { since, databases, .. }| DiagnosticAnalysisIssue::PoolRests {
            since: since.clone(),
            databases: databases.clone(),
        });
        // Nobody asks it before another read has found room, so no try of its own can say why.
        let load = || owners.scheduler.awaited_load(&key).map(|load| DiagnosticAnalysisIssue::PutOff { load });
        if let Some(issue) = rest.or_else(load).filter(|_| still_waits) {
            defer_question(owners.storage.outbox, intent, issue).await?;
        }
        Ok(())
    }

    /// A question that fails for a reason nobody planned for rests while the others go on, and then this is false. After its
    /// last try it leaves the queue, and its incident says why. One that breaks a rule itself has only that try.
    async fn costs_only_itself(
        &self,
        owners: &mut QueueOwners<'_, '_>,
        started: tokio::time::Instant,
        intent: &DiagnosticInvestigationIntent,
        result: Judged<()>,
    ) -> Result<bool> {
        let key = intent.key()?;
        let records = owners.storage.outbox.records().clone();
        let (error, breaks_a_rule) = match result {
            Ok(()) => {
                records.went_well(Stage::AskedQuestions, &key).await?;
                return Ok(true);
            }
            Err(Rejected::Rule(error)) => (error, true),
            Err(Rejected::Failed(error)) if is_its_own(&error) => (error, false),
            Err(Rejected::Failed(error)) => return Err(error),
        };
        let state = owners.scheduler.focused_state(&key);
        if let Some(state) = state.as_ref().filter(|_| breaks_a_rule) {
            lose(owners.storage.outbox, intent, &state.job, &error);
        }
        let connection = state.as_ref().map(|state| state.job.connection.as_str());
        let (is_final, is_own_fault) = (breaks_a_rule, breaks_a_rule);
        let failed = Failed { connection, is_final, is_own_fault, ..Failed::new(Stage::AskedQuestions, &key) };
        if let Fate::GivenUp { failures } = records.failed(failed, &error).await?
            && let Some(state) = &state
        {
            let issue = DiagnosticAnalysisIssue::GivenUp { rule: rule_of(&error), tries: failures };
            give_up(owners, started, intent, state, issue).await?;
            return Ok(true);
        }
        Ok(false)
    }

    async fn reconcile_source_read(
        &self,
        owners: &mut QueueOwners<'_, '_>,
        started: tokio::time::Instant,
        round: &Round,
        intent: &DiagnosticInvestigationIntent,
        job: &FocusedJob,
    ) -> Result<bool> {
        let Some(result) = owners.storage.outbox.consumed_source_read_result(intent).await? else {
            return Ok(false);
        };
        let used = self.use_of(owners.storage, intent, job, &result, round).await?;
        if matches!(used, Use::Unknown) {
            return Ok(false);
        }
        let key = intent.key()?;
        let update = owners.scheduler.reconcile_completed_focus(
            &key,
            &result,
            started.elapsed(),
            culprit_collector::clock::now(),
        )?;
        owners.scheduler.persisted(owners.journal.update_scheduler(update).await?)?;
        match used {
            Use::Impossible(issue) => retire(owners, started, &key, Some(issue)).await?,
            _ => was_answered(owners.storage.outbox, intent, job).await?,
        }
        Ok(true)
    }

    async fn cancel_stale(
        &self,
        owners: &mut QueueOwners<'_, '_>,
        started: tokio::time::Instant,
        round: &Round,
        intent: &DiagnosticInvestigationIntent,
        job: &FocusedJob,
    ) -> Judged<()> {
        let storage = &mut *owners.storage;
        let Some((source, row)) =
            resolve_question(storage.outbox, &job.connection, &intent.focus, storage.recovery, round).await?
        else {
            return Ok(());
        };
        // One that isn't about its record or its incident any more can't be answered.
        check_record(intent, &source, &row).map_err(Rejected::Rule)?;
        let current = owners
            .storage
            .outbox
            .diagnostic_input(&intent.focus.parent().capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
            .await?;
        let Some(checkpoint) = current.checkpoint else {
            return Ok(());
        };
        let episode = checkpoint.episodes.iter().find(|episode| episode.id == intent.episode_id);
        if episode.is_some_and(|episode| !episode.matches_focus(&intent.focus)) {
            let broken = locate_error!(DeliveryProblem::Integrity.error(), "investigation.question.other_incident");
            return Err(Rejected::Rule(broken));
        }
        let owed = episode.filter(|episode| episode.needs_question(&intent.focus));
        let issue = match (held_back(owners.storage.outbox, intent, job)?, owed) {
            (Some(issue), _) => issue,
            (None, None) if episode.is_none() && intent.focus.activity_participant().is_some() => {
                DiagnosticAnalysisIssue::NativeContextGone
            }
            (None, None) => DiagnosticAnalysisIssue::PolicyChanged,
            (None, Some(episode)) => {
                match self.metadata_issue(owners.backend, owners.storage.outbox, job, intent, episode)? {
                    Some(issue) => issue,
                    None => {
                        let Some(state) = owners.scheduler.focused_state(&job.key) else { return Ok(()) };
                        let why = self.why_not_again(owners.backend, owners.journal, intent, &state, Some(episode));
                        let Some(issue) = why.await? else { return Ok(()) };
                        issue
                    }
                }
            }
        };
        if round.stopped.is_cancelled() {
            return Ok(());
        }
        if owed.is_some() {
            defer_question(owners.storage.outbox, intent, issue.clone()).await?;
        }
        cancel(owners, started, &job.key, issue).await?;
        Ok(())
    }

    /// Why a settled attempt frees its slot, although its incident still has the question open. A lookup has one try. One of
    /// the main read makes room for a lookup that has had no turn yet, because what that one asks for can be gone before the
    /// next try. Then the main read comes up again. An uncertain cancellation still owns the slot and the source until the
    /// server confirms the stop.
    async fn why_not_again(
        &self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        journal: &FleetJournal,
        intent: &DiagnosticInvestigationIntent,
        state: &FocusedRuntimeState,
        episode: Option<&DiagnosticEpisode>,
    ) -> Result<Option<DiagnosticAnalysisIssue>> {
        if state.status != FocusStatus::Pending || state.source_work != SourceWorkState::Quiescent {
            return Ok(None);
        }
        if intent.focus.selector().is_preliminary() {
            return Ok(Some(DiagnosticAnalysisIssue::EvidenceUnavailable));
        }
        if let Some(unproven) = unproven_answer(intent, episode) {
            return Ok(Some(unproven));
        }
        let target = self.targets.iter().find(|target| target.id == state.job.target);
        let (Some(target), Some(binding), Some(episode)) = (target, self.bindings.get(&state.job.target), episode)
        else {
            return Ok(None);
        };
        let owes = planning::owes_a_lookup(backend, journal, (target, binding), intent, episode).await?;
        // The incident knows already what the try of its main question came to.
        Ok(owes.then(|| episode.issue.clone().unwrap_or(DiagnosticAnalysisIssue::EvidenceUnavailable)))
    }

    fn metadata_issue(
        &self,
        backend: &dyn FleetBackend<BuiltinCaptureFiles>,
        outbox: &Outbox,
        job: &FocusedJob,
        intent: &DiagnosticInvestigationIntent,
        episode: &DiagnosticEpisode,
    ) -> Result<Option<DiagnosticAnalysisIssue>> {
        let Some(target) = self.targets.iter().find(|target| target.id == job.target) else {
            return Ok(Some(DiagnosticAnalysisIssue::PolicyChanged));
        };
        let binding = self.bindings.get(&job.target).ok_or_else(|| locate_error!(state_failed()))?;
        if !binding.matches_scope(intent.qualification.scope()) {
            return Ok(Some(DiagnosticAnalysisIssue::SourceChanged));
        }
        let Some(revision) = planning::metadata(backend.route_revision(&target.connection))?.flatten() else {
            return Ok(Some(DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: None }));
        };
        if revision != binding.revision {
            return Ok(Some(DiagnosticAnalysisIssue::SourceChanged));
        }
        if let Some(issue) = self.bindings.refusal(job) {
            return Ok(Some(issue.clone()));
        }
        let Some(catalog) = planning::metadata(backend.telemetry_recipes(&target.connection))? else {
            return Ok(Some(DiagnosticAnalysisIssue::Unsupported));
        };
        if let Err(broken) = planning::check_catalog(&catalog) {
            return Ok(Some(lose(outbox, intent, job, &broken)));
        }
        let Some(recipe) = catalog.iter().find(|recipe| {
            recipe.id == intent.qualification.recipe_id() && recipe.version == intent.qualification.recipe_version()
        }) else {
            return Ok(Some(DiagnosticAnalysisIssue::Unsupported));
        };
        let Some(component) = planning::metadata(backend.qualification_component(&target.connection))? else {
            return Ok(Some(DiagnosticAnalysisIssue::SourceUnavailable { code: None, stopped: None }));
        };
        let Some(component) = component else {
            return Ok(Some(DiagnosticAnalysisIssue::CostUnqualified));
        };
        let budget = binding.usable_budget(backend, target)?;
        Ok(budget
            .as_ref()
            .is_none_or(|budget| !intent.matches_admission(episode, recipe, &component, budget))
            .then_some(DiagnosticAnalysisIssue::PolicyChanged))
    }

    async fn prune_receipts(
        &mut self,
        journal: &FleetJournal,
        outbox: &mut Outbox,
        now: Duration,
        cancellation: &CancellationToken,
    ) -> Result<()> {
        let receipts = journal.focused_receipt_episode_ids().await?;
        if receipts.is_empty() {
            self.maintenance.receipts = Some(receipts);
            return Ok(());
        }
        if self.maintenance.receipts.as_ref() == Some(&receipts) && now < self.maintenance.next_receipt_scan {
            return Ok(());
        }
        let mut retained = BTreeSet::new();
        let mut cursor = None;
        loop {
            if cancellation.is_cancelled() {
                return Ok(());
            }
            let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, cursor.as_deref(), 1).await?;
            for checkpoint in page.checkpoints {
                retained.extend(
                    checkpoint
                        .episodes
                        .into_iter()
                        .map(|episode| episode.into_history().id)
                        .filter(|id| receipts.contains(id)),
                );
            }
            cursor = page.next_cursor;
            if cursor.is_none() {
                break;
            }
        }
        if !cancellation.is_cancelled() {
            journal.prune_focused_receipts(&retained).await?;
            self.maintenance.receipts = Some(retained);
            self.maintenance.next_receipt_scan = now.saturating_add(RECEIPT_SCAN_CADENCE);
        }
        Ok(())
    }

    /// What became of the result of a question. If nobody can use it, this try is counted here.
    async fn use_of(
        &self,
        storage: &mut CaptureStorage<'_, NativeRange>,
        intent: &DiagnosticInvestigationIntent,
        job: &FocusedJob,
        result: &DiagnosticCaptureRef,
        round: &Round,
    ) -> Result<Use> {
        if round.stopped.is_cancelled() {
            return Ok(Use::Unknown);
        }
        let known = |is_over: bool| if is_over { Use::Over } else { Use::Unknown };
        if let Some(unusable) = storage.outbox.unusable_answer(&result.capture.observation_id).await? {
            return unusable_answer(storage.outbox, intent, job, result, unusable).await.map(Use::Impossible);
        }
        let state = storage.outbox.diagnostic_input_state(result, DIAGNOSTIC_CONTROLLER_VERSION).await?;
        if state == DiagnosticInputState::Consumed
            && storage.outbox.is_quarantined(&result.capture.observation_id).await?
        {
            return Ok(Use::Over);
        }
        let locally_consumed = match state {
            DiagnosticInputState::Pending => return Ok(Use::Unknown),
            state @ (DiagnosticInputState::Consumed | DiagnosticInputState::EvidenceOnly) => {
                let authenticated = async {
                    let input = storage
                        .outbox
                        .diagnostic_input(&result.capture.observation_id, DIAGNOSTIC_CONTROLLER_VERSION)
                        .await?;
                    let manifest = storage.outbox.verify(&result.capture.observation_id).await?;
                    let is_answer = input.parent == *result
                        && result_matches_intent(&input.source, manifest.investigation.as_ref(), intent)?;
                    Ok::<_, Error>(is_answer)
                }
                .await;
                match authenticated {
                    Ok(true) => state == DiagnosticInputState::Consumed,
                    Ok(false) => return other_answer(storage.outbox, intent, job).await.map(Use::Impossible),
                    // Archive acknowledgement may evict raw bytes before compacting their consumption row.
                    Err(error) if storage.recovery.is_some() && is_missing(&error) => false,
                    Err(error) => return Err(error),
                }
            }
            DiagnosticInputState::Missing => false,
        };
        let Some(recovery) = storage.recovery else {
            return Ok(known(locally_consumed));
        };
        if storage.outbox.recovery_store_id() != Some(recovery.id()) {
            return Err(locate_error!(DeliveryProblem::DestinationChanged.error()));
        }
        let read = async {
            check_archive_answers(recovery)?;
            let manifest = recovery.capture_manifest(&result.capture).await?;
            if culprit_evidence::delivery::heads::capture_reference(&manifest)? != *result
                || !result_matches_intent(&manifest.source, manifest.investigation.as_ref(), intent)?
            {
                return Ok(None);
            }
            let recovered =
                crate::collector::delivery::diagnostic_recovery::load_diagnostic_input(recovery, &manifest.range_id)
                    .await?;
            let recovered = recovered.range();
            if recovered.manifest_digest() != manifest.digest()?
                || culprit_evidence::delivery::heads::capture_reference(recovered.manifest())? != *result
                || !result_matches_intent(
                    &recovered.manifest().source,
                    recovered.manifest().investigation.as_ref(),
                    intent,
                )?
            {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            recovery.diagnostic_input_pending(result, DIAGNOSTIC_CONTROLLER_VERSION).await.map(|pending| Some(!pending))
        };
        match read_recovery(read, round).await {
            // Without the archived result nothing can tell whether it was used, and nobody can use it any more.
            Err(error) if is_unusable(&error) && error.detail != DeliveryProblem::NotReady.error().detail => {
                Ok(Use::Over)
            }
            Err(error) if super::evidence::evidence_unavailable(&error) => Ok(Use::Unknown),
            recovered => match recovered? {
                Some(Some(is_consumed)) => Ok(known(is_consumed)),
                Some(None) => other_answer(storage.outbox, intent, job).await.map(Use::Impossible),
                None => Ok(Use::Unknown),
            },
        }
    }
}

/// What became of the result of a question.
enum Use {
    /// Its diagnosis is still to come, or nobody can tell now.
    Unknown,
    /// Nobody needs the question any more, because its result was used.
    Over,
    /// Nobody can use it, so the question is still open or was given up. Its incident says so.
    Impossible(DiagnosticAnalysisIssue),
}

/// If nobody knows which run of the server an answer was from, the next question like it is about a later look at the trouble.
fn unproven_answer(
    intent: &DiagnosticInvestigationIntent,
    episode: Option<&DiagnosticEpisode>,
) -> Option<DiagnosticAnalysisIssue> {
    let DiagnosticFocus::SourceRead { focus } = &intent.focus else { return None };
    let dropped = episode?.source_reads.get_focus(focus)?.unproven_try()?;
    let is_its_own = intent.native_execution()?.asks_about_no_later_look(dropped.waits_for_a_look_after()?);
    is_its_own.then(|| dropped.clone())
}

/// A question is only about the record that raised it.
pub(super) fn check_record(
    intent: &DiagnosticInvestigationIntent,
    source: &CollectionDescription,
    row: &ExportedRecord,
) -> Result<()> {
    if intent.matches_parent_record(source, row) {
        return Ok(());
    }
    Err(locate_error!(DeliveryProblem::Integrity.error(), "investigation.question.other_record"))
}

/// Its answer was used, so what went wrong on the way to it doesn't count any more.
async fn was_answered(outbox: &Outbox, intent: &DiagnosticInvestigationIntent, job: &FocusedJob) -> Result<()> {
    outbox.records().went_well(Stage::Questions, &planning::saved_piece(&job.target, intent)?).await
}

/// A page that many wait for is still waited for when one read about it came too late, and work that runs too long comes
/// back. The journal keeps such a question open, so that it is asked again when its incident raises it. Without the
/// incident nobody does.
async fn came_too_late(
    outbox: &Outbox,
    intent: &DiagnosticInvestigationIntent,
) -> Result<Option<DiagnosticAnalysisIssue>> {
    // A shared question has a wider target than the incident that raised it.
    let target = match (&intent.focus, intent.focus.activity_participant()) {
        (DiagnosticFocus::SourceRead { focus }, _) => &focus.target,
        (_, Some(asked_about)) => &asked_about.target,
        (_, None) => return Ok(None),
    };
    let checkpoint = outbox.diagnostic_checkpoint(target, DIAGNOSTIC_CONTROLLER_VERSION).await?;
    let incidents = checkpoint.iter().flat_map(|checkpoint| &checkpoint.episodes);
    let mut own = incidents.filter(|incident| incident.id == intent.episode_id);
    let is_open = own.any(|incident| match &intent.focus {
        DiagnosticFocus::SourceRead { focus } => incident.may_ask_about_the_next(focus),
        _ => incident.may_ask_again(),
    });
    Ok(is_open.then_some(DiagnosticAnalysisIssue::NativeContextGone))
}

/// This question breaks a rule. Returns what its incident says about it.
fn lose(
    outbox: &Outbox,
    intent: &DiagnosticInvestigationIntent,
    job: &FocusedJob,
    broken: &Error,
) -> DiagnosticAnalysisIssue {
    let server = intent.qualification.scope().target();
    lose_question(outbox, &job.connection, &server, &intent.episode_id, broken)
}

/// This try of a question brought nothing because of a broken rule, and nothing was wrong with the server. So it counts
/// like any other failed try. Returns what its incident says until the next one, or after the last. A question that has
/// only one chance ends with it.
async fn count_try(
    outbox: &Outbox,
    intent: &DiagnosticInvestigationIntent,
    job: &FocusedJob,
    broken: &Error,
) -> Result<DiagnosticAnalysisIssue> {
    if intent.focus.population_participant().is_some() {
        return Ok(DiagnosticAnalysisIssue::EvidenceUnavailable);
    }
    let (piece, server) = (planning::saved_piece(&job.target, intent)?, intent.qualification.scope().target());
    let (connection, incident) = (&job.connection, &intent.episode_id);
    let tried = planning::Tried { piece: &piece, connection, server: &server, incident };
    let given_up = tried.counts(outbox, broken, true).await?;
    Ok(given_up.unwrap_or_else(|| DiagnosticAnalysisIssue::NotPlanned { rule: Some(rule_of(broken)) }))
}

/// The same for a rule that is counted nowhere yet.
pub(super) async fn lose_try(
    outbox: &Outbox,
    intent: &DiagnosticInvestigationIntent,
    job: &FocusedJob,
    broken: &Error,
) -> Result<DiagnosticAnalysisIssue> {
    lose(outbox, intent, job, broken);
    count_try(outbox, intent, job, broken).await
}

/// What the incident of a question in the queue says while its next try has to wait, or because there is none.
pub(super) fn held_back(
    outbox: &Outbox,
    intent: &DiagnosticInvestigationIntent,
    job: &FocusedJob,
) -> Result<Option<DiagnosticAnalysisIssue>> {
    let piece = outbox.records().held_back(Stage::Questions, &planning::saved_piece(&job.target, intent)?);
    Ok(piece.map(|piece| {
        if piece.given_up {
            DiagnosticAnalysisIssue::GivenUp { rule: piece.rule, tries: piece.failures }
        } else {
            DiagnosticAnalysisIssue::NotPlanned { rule: Some(piece.rule) }
        }
    }))
}

/// Counts the try and says in the incident that its answer can't be used. Returns what it says.
async fn unusable_answer(
    outbox: &mut Outbox,
    intent: &DiagnosticInvestigationIntent,
    job: &FocusedJob,
    result: &DiagnosticCaptureRef,
    unusable: UnusableAnswer,
) -> Result<DiagnosticAnalysisIssue> {
    let (UnusableAnswer::Damaged(broken) | UnusableAnswer::Misfit(broken)) = &unusable;
    let issue = count_try(outbox, intent, job, broken).await?;
    match unusable {
        UnusableAnswer::Damaged(_) => {
            // The receipt names the capture and says nothing about its content.
            let attempt = DiagnosticAttemptReceipt { capture: result.capture.clone(), manifest_sha256: None };
            leave_unanswered(outbox, intent, Some(attempt), SourceWorkState::Quiescent, &issue).await?;
        }
        UnusableAnswer::Misfit(_) if issue.outlasts_polls() => {
            defer_question(outbox, intent, issue.clone()).await?;
        }
        UnusableAnswer::Misfit(_) => {}
    }
    Ok(issue)
}

/// The same when the journal has the answer to something else as the result, so nobody knows what became of the read.
async fn other_answer(
    outbox: &mut Outbox,
    intent: &DiagnosticInvestigationIntent,
    job: &FocusedJob,
) -> Result<DiagnosticAnalysisIssue> {
    let broken = locate_error!(DeliveryProblem::Integrity.error(), "investigation.result.other_question");
    let issue = lose_try(outbox, intent, job, &broken).await?;
    leave_unanswered(outbox, intent, None, SourceWorkState::Unconfirmed, &issue).await?;
    Ok(issue)
}

async fn leave_unanswered(
    outbox: &mut Outbox,
    intent: &DiagnosticInvestigationIntent,
    attempt: Option<DiagnosticAttemptReceipt>,
    source_work: SourceWorkState,
    issue: &DiagnosticAnalysisIssue,
) -> Result<()> {
    let event = intent.record_attempt(attempt, source_work, without_answer(issue.clone()))?;
    record_investigation(outbox, event).await.map(drop)
}

/// `unused` is why nobody can use its result.
async fn retire(
    owners: &mut QueueOwners<'_, '_>,
    started: tokio::time::Instant,
    key: &str,
    unused: Option<DiagnosticAnalysisIssue>,
) -> Result<()> {
    let update = owners.scheduler.retire_focused(key, started.elapsed(), culprit_collector::clock::now())?;
    let clock = match unused {
        None => owners.journal.retire_focused(update).await?,
        Some(issue) => owners.journal.cancel_focused(update, issue).await?,
    };
    owners.scheduler.persisted(clock)?;
    owners.storage.outbox.release_investigation_parent(key).await
}

async fn cancel(
    owners: &mut QueueOwners<'_, '_>,
    started: tokio::time::Instant,
    key: &str,
    issue: DiagnosticAnalysisIssue,
) -> Result<()> {
    let update = owners.scheduler.cancel_focused(key, started.elapsed(), culprit_collector::clock::now())?;
    owners.scheduler.persisted(owners.journal.cancel_focused(update, issue).await?)?;
    owners.storage.outbox.release_investigation_parent(key).await
}

/// A read that may still run keeps its place until it has ended.
async fn give_up(
    owners: &mut QueueOwners<'_, '_>,
    started: tokio::time::Instant,
    intent: &DiagnosticInvestigationIntent,
    state: &FocusedRuntimeState,
    issue: DiagnosticAnalysisIssue,
) -> Result<()> {
    if matches!(state.status, FocusStatus::Completed { .. }) {
        return retire(owners, started, &state.job.key, None).await;
    }
    if !is_idle(state) {
        return Ok(());
    }
    // What is wrong with the question may be its incident. Then only the receipt has the reason.
    match defer_question(owners.storage.outbox, intent, issue.clone()).await {
        Err(error) if !is_its_own(&error) => return Err(error),
        _ => {}
    }
    cancel(owners, started, &state.job.key, issue).await
}

/// Nothing of it runs at the source, so it can be dropped.
fn is_idle(state: &FocusedRuntimeState) -> bool {
    state.status == FocusStatus::Pending
        && matches!(state.source_work, SourceWorkState::NotStarted | SourceWorkState::Quiescent)
}

#[cfg(test)]
mod tests;

pub(super) fn result_matches_intent(
    source: &CollectionDescription,
    lineage: Option<&DiagnosticInvestigationLineage>,
    intent: &DiagnosticInvestigationIntent,
) -> Result<bool> {
    let Some(lineage) = lineage else {
        return Ok(false);
    };
    let actual = lineage.checked_intent().map_err(|_| locate_error!(DeliveryProblem::Integrity.error()))?;
    Ok(lineage.is_of(intent) && actual.matches_result_source(source))
}
