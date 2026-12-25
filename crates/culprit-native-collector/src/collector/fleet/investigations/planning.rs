//! Prepare bounded questions from retained native evidence. This module never opens a source or grants admission.

use super::{
    FOCUSED_COOLDOWN_SECONDS, RouteBindings,
    evidence::resolve_optional_evidence,
    routes::{PlanningPosition, PlanningQuestionCursor, RouteBinding},
};
use crate::collector::delivery::recovery::RecoveryStore;
use crate::collector::diagnostics::{defer_question, record_investigation};
use crate::collector::fleet::FleetBackend;
use crate::collector::fleet::FleetJournal;
use crate::collector::fleet::admission_state::FocusedJob;
use crate::collector::fleet::journal::FocusedStage;
use crate::collector::outbox::DiagnosticInput;
use crate::collector::outbox::Outbox;
use culprit_core::telemetry::*;
use culprit_model::ComponentVersion;
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_model::locate_error;
use culprit_model::{ErrorCode, Result};
use culprit_protocol::RecipePurpose;
use culprit_protocol::recipes::recipe_catalog_is_valid;
use culprit_protocol::{DiagnosticLifecycle, SourceWorkState, collector_fleet::MAX_FLEET_TARGETS};
use std::{
    collections::{BTreeMap, BTreeSet},
    pin::Pin,
    time::Duration,
};
use tokio_util::sync::CancellationToken;
mod page_tasks;
mod source_reads;
mod task_holders;
mod writers;

const MAX_CHECKPOINTS_PER_PASS: usize = 8;
const MAX_EPISODES_PER_PASS: usize = 128;
const MAX_QUESTIONS_PER_PASS: usize = 8;
pub(super) const PLANNING_TIME: Duration = Duration::from_secs(2);
/// The closed primary roster has at most two questions for one fixed incident signal. Source questions have
/// their own unique finite slots. This bounds settled metadata; it grants neither a route nor native work.
pub(in crate::collector::fleet) const MAX_PRIMARY_STAGES_PER_EPISODE: usize = 2;

pub(super) struct PreparedInvestigation {
    pub intent: DiagnosticInvestigationIntent,
    pub job: FocusedJob,
    pub route_revision: String,
}

struct EvidencePlanner<'a> {
    backend: &'a dyn FleetBackend<BuiltinCaptureFiles>,
    journal: &'a FleetJournal,
    recovery: Option<&'a dyn RecoveryStore<NativeRange>>,
    cancellation: &'a CancellationToken,
    population_frames: BTreeMap<String, DiagnosticInput>,
    execution_owners: BTreeMap<String, SourceReadExecutionScope>,
}

#[derive(Clone)]
struct SelectedRoute {
    recipe: RecipeDescriptor,
    component: ComponentVersion,
    revision: String,
}

#[derive(Clone, Debug, PartialEq)]
enum EpisodeQuestion<'a> {
    Primary(RecipeSelector),
    Followup(&'a SourceReadStage),
}

impl EpisodeQuestion<'_> {
    fn selector(&self) -> RecipeSelector {
        match self {
            Self::Primary(selector) => selector.clone(),
            Self::Followup(stage) => stage.focus.question.selector(),
        }
    }
}

/// The idle round over every saved incident. It goes on where the last one stopped.
pub(super) async fn prepare(
    backend: &dyn FleetBackend<BuiltinCaptureFiles>,
    journal: &FleetJournal,
    outbox: &mut Outbox,
    recovery: Option<&dyn RecoveryStore<NativeRange>>,
    targets: &[FleetTarget],
    bindings: &RouteBindings,
    cancellation: &CancellationToken,
) -> Result<Vec<PreparedInvestigation>> {
    if cancellation.is_cancelled() {
        return Ok(Vec::new());
    }
    if targets.len() > MAX_FLEET_TARGETS {
        return Err(locate_error!(DeliveryProblem::Capacity.error()));
    }
    let stopped = CancellationToken::new();
    let work = Box::pin(bounded(Round::new(backend, journal, recovery, targets, bindings, &stopped), outbox));
    match within(PLANNING_TIME, cancellation, &stopped, work).await {
        Ok(_) if cancellation.is_cancelled() => Ok(Vec::new()),
        result => result,
    }
}

/// The newest incidents of the database that was just read.
pub(super) async fn after_read(
    mut round: Round<'_>,
    outbox: &mut Outbox,
    checkpoint: &DiagnosticCheckpoint,
    queued: &BTreeSet<String>,
) -> Result<Vec<PreparedInvestigation>> {
    let live = |episode: &&DiagnosticEpisode| {
        // A task that waits for a page was seen once, and nothing tells whether it still waits.
        let current = episode.lifecycle == DiagnosticLifecycle::Active || episode.signal.task_point().is_some();
        episode.signal.activity_key().is_some() && current && episode.report.is_none() && !queued.contains(&episode.id)
    };
    let mut episodes = checkpoint.episodes.iter().filter(live).collect::<Vec<_>>();
    episodes.sort_by_key(|episode| std::cmp::Reverse(episode.first_seen_at.datetime()));
    for episode in episodes {
        if round.is_over() || !round.ask(outbox, episode, None).await? {
            break;
        }
    }
    Ok(round.prepared)
}

/// Stops the work through its own token when the time is up. A cache commit that has begun is awaited, never dropped
/// to satisfy a timer; there is no detached cancellation task or native source future here.
/// The work is boxed, because every future around it would otherwise hold a copy of the whole round on the stack.
pub(super) async fn within<T>(
    limit: Duration,
    cancellation: &CancellationToken,
    stopped: &CancellationToken,
    work: Pin<Box<impl Future<Output = T>>>,
) -> T {
    let finished = CancellationToken::new();
    let work = async {
        let result = work.await;
        finished.cancel();
        result
    };
    let relay = async {
        tokio::select! { biased;
            _ = cancellation.cancelled() => stopped.cancel(),
            _ = tokio::time::sleep(limit) => stopped.cancel(),
            _ = finished.cancelled() => {},
        }
    };
    tokio::join!(work, relay).0
}

async fn bounded(mut round: Round<'_>, outbox: &mut Outbox) -> Result<Vec<PreparedInvestigation>> {
    let bindings = round.bindings;
    let mut place = bindings.planning_position();
    let mut scanned = 0;
    for _ in 0..MAX_CHECKPOINTS_PER_PASS {
        if round.is_stopped() {
            break;
        }
        let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, place.checkpoint.as_deref(), 1).await?;
        let Some(checkpoint) = page.checkpoints.first() else {
            bindings.set_planning_position(PlanningPosition::default());
            break;
        };
        while place.episode < checkpoint.episodes.len() {
            if round.is_over() || scanned == MAX_EPISODES_PER_PASS {
                return Ok(round.prepared);
            }
            scanned += 1;
            let episode = &checkpoint.episodes[place.episode];
            if !round.ask(outbox, episode, Some(&mut place)).await? || round.is_stopped() {
                return Ok(round.prepared);
            }
            place = PlanningPosition::at_episode(place.checkpoint, place.episode + 1);
            bindings.set_planning_position(place.clone());
            tokio::task::yield_now().await;
        }
        place = PlanningPosition::at_episode(page.next_cursor, 0);
        bindings.set_planning_position(place.clone());
        if place.checkpoint.is_none() {
            break;
        }
    }
    Ok(round.prepared)
}

/// The questions of one round, within its limit.
pub(super) struct Round<'a> {
    evidence: EvidencePlanner<'a>,
    targets: &'a [FleetTarget],
    bindings: &'a RouteBindings,
    routes: BTreeMap<(String, Vec<u8>), Option<SelectedRoute>>,
    populations: BTreeSet<String>,
    seen: BTreeSet<String>,
    questions: usize,
    prepared: Vec<PreparedInvestigation>,
}

impl<'a> Round<'a> {
    pub(super) fn new(
        backend: &'a dyn FleetBackend<BuiltinCaptureFiles>,
        journal: &'a FleetJournal,
        recovery: Option<&'a dyn RecoveryStore<NativeRange>>,
        targets: &'a [FleetTarget],
        bindings: &'a RouteBindings,
        cancellation: &'a CancellationToken,
    ) -> Self {
        Self {
            evidence: EvidencePlanner {
                backend,
                journal,
                recovery,
                cancellation,
                population_frames: BTreeMap::new(),
                execution_owners: BTreeMap::new(),
            },
            targets,
            bindings,
            routes: BTreeMap::new(),
            populations: BTreeSet::new(),
            seen: BTreeSet::new(),
            questions: 0,
            prepared: Vec::new(),
        }
    }

    fn is_stopped(&self) -> bool {
        self.evidence.cancellation.is_cancelled()
    }

    fn is_over(&self) -> bool {
        self.is_stopped() || self.questions == MAX_QUESTIONS_PER_PASS
    }

    /// Prepares the first question that can be asked about this incident. False when the round ended before that was
    /// known. A round that goes on later keeps its place.
    async fn ask(
        &mut self,
        outbox: &mut Outbox,
        episode: &DiagnosticEpisode,
        mut place: Option<&mut PlanningPosition>,
    ) -> Result<bool> {
        let available = possible_questions(episode);
        if !episode.has_owed_question() || available.is_empty() {
            return Ok(true);
        }
        let selectors = available.iter().map(|question| question.selector()).collect::<Vec<_>>();
        let (resume_target, resume_question) =
            place.as_deref().map_or((0, None), |place| (place.target, place.question.clone()));
        let (targets, bindings) = (self.targets, self.bindings);
        let mut selected_resources = BTreeSet::new();
        let mut refused_before = None;
        for (target_index, target) in targets.iter().enumerate().skip(resume_target) {
            if self.is_over() {
                return Ok(false);
            }
            let Some(binding) = bindings.get(&target.id).filter(|binding| {
                binding.matches_episode(&episode.scope) && binding.observed_after(episode.last_seen_at.as_str())
            }) else {
                continue;
            };
            if binding.budget(self.evidence.backend, target)?.is_none() {
                continue;
            }
            if !selected_resources.insert(binding.source.target.telemetry_id()?) {
                continue;
            }
            let question_offset = if target_index == resume_target {
                resume_question.as_ref().map_or(0, |cursor| cursor.offset(episode, &selectors))
            } else {
                0
            };
            for question in available.iter().skip(question_offset) {
                if self.is_over() {
                    return Ok(false);
                }
                // Each inspected question pays before metadata or recovery work. The cursor only ensures
                // fairness; native identity and admission are always checked again through their owners.
                self.questions += 1;
                if let Some(place) = place.as_deref_mut() {
                    place.target = target_index;
                    place.question = Some(PlanningQuestionCursor::after(episode, question.selector()));
                    bindings.set_planning_position(place.clone());
                }
                match self.can_ask(outbox, target, episode, binding, question).await? {
                    // An incident has one question in work at a time, so its others go first.
                    Some(candidate) if candidate.job.refused_before => {
                        refused_before = refused_before.or(Some(candidate))
                    }
                    Some(candidate) => {
                        self.prepared.push(candidate);
                        return Ok(true);
                    }
                    None => {}
                }
            }
            if let Some(place) = place.as_deref_mut() {
                place.target = target_index + 1;
                place.question = None;
                bindings.set_planning_position(place.clone());
            }
            // One saved route owns each physical resource question. Refusal never probes its aliases.
        }
        self.prepared.extend(refused_before);
        Ok(true)
    }

    async fn can_ask(
        &mut self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        episode: &DiagnosticEpisode,
        binding: &RouteBinding,
        question: &EpisodeQuestion<'_>,
    ) -> Result<Option<PreparedInvestigation>> {
        let journal = self.evidence.journal;
        let requested = question.selector();
        if self.route(target, binding, &requested)?.is_none() {
            return Ok(None);
        }
        if let EpisodeQuestion::Followup(stage) = question
            && matches!(
                journal.focused_stage(&stage.key(&episode.id)?).await?,
                Some(FocusedStage::Outstanding | FocusedStage::Completed)
            )
        {
            return Ok(None);
        }
        let population_stage = if requested.requires_original_population() {
            let stage = requested.population_stage_key(&episode.first.capture_ref(), &binding.source.target)?;
            // It gets one chance for all incidents of its poll, whatever comes of it. Their other questions follow.
            if self.populations.contains(&stage) || journal.focused_stage(&stage).await?.is_some() {
                return Ok(None);
            }
            Some(stage)
        } else {
            None
        };
        let Some(focus) = self.evidence.focus(outbox, target, episode, binding, question.clone()).await? else {
            return Ok(None);
        };
        // A trigger without its own original token cannot consume a valid sibling's population.
        if let Some(stage) = population_stage {
            self.populations.insert(stage);
        }
        let Some(route) = self.route(target, binding, &focus.selector())? else {
            return Ok(None);
        };
        let Some(mut candidate) = self.evidence.question(outbox, target, &route, episode, binding, *focus).await?
        else {
            return Ok(None);
        };
        if !self.seen.insert(candidate.intent.episode_stage_key()?) {
            return Ok(None);
        }
        if let Some(issue) = self.bindings.refusal(&candidate.job).cloned() {
            if candidate.intent.focus.population_participant().is_none() {
                defer_question(outbox, &candidate.intent, issue).await?;
            } else if episode.investigation_event.is_none() {
                // The incident's state belongs to its general question, so its history says once what is missing.
                let outcome = DiagnosticInvestigationOutcome::Stopped { issue };
                let event = candidate.intent.record_attempt(None, SourceWorkState::NotStarted, outcome)?;
                record_investigation(outbox, event).await?;
            }
            return Ok(None);
        }
        if self.bindings.was_refused(&candidate.job) {
            candidate.job = candidate.job.asked_again_after_a_refusal();
        }
        Ok(Some(candidate))
    }

    fn route(
        &mut self,
        target: &FleetTarget,
        binding: &RouteBinding,
        selector: &RecipeSelector,
    ) -> Result<Option<SelectedRoute>> {
        let key = route_key(target, selector)?;
        if let Some(known) = self.routes.get(&key) {
            return Ok(known.clone());
        }
        let route = select_route(self.evidence.backend, target, &binding.revision, selector)?;
        self.routes.insert(key, route.clone());
        Ok(route)
    }
}

/// The general questions come first, except when a follow-up can't wait for them.
fn possible_questions(episode: &DiagnosticEpisode) -> Vec<EpisodeQuestion<'_>> {
    let engine = episode.scope.target.engine();
    let (urgent, others): (Vec<_>, Vec<_>) = episode
        .source_read_admission_order()
        .into_iter()
        .partition(|stage| stage.focus.question.is_urgent(engine.clone()));
    let primary = primary_questions(episode).into_iter().flatten().map(EpisodeQuestion::Primary);
    urgent
        .into_iter()
        .map(EpisodeQuestion::Followup)
        .chain(primary)
        .chain(others.into_iter().map(EpisodeQuestion::Followup))
        .collect()
}

fn primary_questions(episode: &DiagnosticEpisode) -> [Option<RecipeSelector>; MAX_PRIMARY_STAGES_PER_EPISODE] {
    if let Some(selector) = episode.signal.recorded_execution_selector() {
        return [Some(selector), None];
    }
    match &episode.signal {
        DiagnosticSignal::LockWait { .. } => [Some(RecipeSelector::Focused(FocusedRecipeKind::Blocking)), None],
        _ => episode.native_primary_questions(),
    }
}

fn route_key(target: &FleetTarget, selector: &RecipeSelector) -> Result<(String, Vec<u8>)> {
    Ok((
        target.id.clone(),
        serde_json::to_vec(selector).map_err(|_| locate_error!(CollectionStop::InvalidPage.error()))?,
    ))
}

fn select_route(
    backend: &dyn FleetBackend<BuiltinCaptureFiles>,
    target: &FleetTarget,
    revision: &str,
    selector: &RecipeSelector,
) -> Result<Option<SelectedRoute>> {
    if metadata(backend.route_revision(&target.connection))?.flatten().as_deref() != Some(revision) {
        return Ok(None);
    }
    let Some(recipes) = metadata(backend.telemetry_recipes(&target.connection))? else {
        return Ok(None);
    };
    if !recipe_catalog_is_valid(&recipes) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let Some(recipe) = recipes.into_iter().find(|recipe| {
        recipe.purpose == RecipePurpose::Investigation
            && recipe.selector == *selector
            && recipe.subjects.iter().any(|subject| subject.accepts(&target.subject))
            && !matches!(recipe.admission, RecipeAdmission::Unqualified)
    }) else {
        return Ok(None);
    };
    let Some(component) = metadata(backend.qualification_component(&target.connection))?.flatten() else {
        return Ok(None);
    };
    if !recipe.admission.matches_component(&component) {
        return Ok(None);
    }
    Ok(Some(SelectedRoute { recipe, component, revision: revision.into() }))
}

impl EvidencePlanner<'_> {
    async fn question(
        &self,
        outbox: &mut Outbox,
        target: &FleetTarget,
        route: &SelectedRoute,
        episode: &DiagnosticEpisode,
        binding: &RouteBinding,
        focus: DiagnosticFocus,
    ) -> Result<Option<PreparedInvestigation>> {
        let Some(budget) = binding.budget(self.backend, target)? else {
            return Ok(None);
        };
        let proposed = if let DiagnosticFocus::SourceRead { focus } = focus {
            let execution = self
                .execution_owners
                .get(&focus.key()?)
                .ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))?;
            DiagnosticInvestigationIntent::new_source_read(
                episode,
                &route.recipe,
                *focus,
                execution.clone(),
                &route.component,
                &budget,
            )
        } else if let Some(owner) = &binding.shared_owner {
            let Some((owner_source, owner_row)) =
                resolve_optional_evidence(outbox, &target.connection, owner, self.recovery, self.cancellation).await?
            else {
                return Ok(None);
            };
            if owner_source != binding.source {
                return Err(locate_error!(DeliveryProblem::Integrity.error()));
            }
            DiagnosticInvestigationIntent::new_shared(
                episode,
                &route.recipe,
                focus,
                &route.component,
                &budget,
                DiagnosticSharedOwner { source: &owner_source, row: &owner_row, reference: owner },
            )
        } else {
            DiagnosticInvestigationIntent::new(episode, &route.recipe, focus, &route.component, &budget)
        };
        let Ok(intent) = proposed else {
            return Ok(None);
        };
        if !binding.matches_scope(intent.qualification.scope()) {
            return Ok(None);
        }
        match self.journal.focused_stage(&intent.episode_stage_key()?).await? {
            Some(FocusedStage::Outstanding | FocusedStage::Completed) => return Ok(None),
            // What the server refused may be asked again in the same words. The refusal itself decides when.
            Some(FocusedStage::Cancelled { key, refused: false }) if key == intent.key()? => return Ok(None),
            _ => (),
        }
        if self.cancellation.is_cancelled() {
            return Ok(None);
        }
        let authority = metadata(
            super::evidence::verify_execution_admission(
                self.backend,
                outbox,
                &target.connection,
                &intent.qualification,
                self.recovery,
                self.cancellation,
            )
            .await,
        )?
        .is_some_and(|status| status == super::evidence::ExecutionAdmissionStatus::Verified);
        if self.cancellation.is_cancelled()
            || !authority
            || metadata(self.backend.route_revision(&target.connection))?.flatten().as_deref()
                != Some(route.revision.as_str())
        {
            return Ok(None);
        }
        // A question about recorded work, or a further one about a page that is already known, can wait its turn.
        let first_seen_at = (intent.focus.activity_participant().is_some() && episode.report.is_none())
            .then(|| episode.first_seen_at.datetime());
        let job =
            crate::collector::fleet::schedule::focused_job(&intent, target, FOCUSED_COOLDOWN_SECONDS, first_seen_at)?;
        Ok(Some(PreparedInvestigation { intent, job, route_revision: route.revision.clone() }))
    }
}

pub(super) fn metadata<T>(result: Result<T>) -> Result<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.detail.is_none() && matches!(error.code, ErrorCode::NotFound | ErrorCode::Unsupported) => {
            Ok(None)
        }
        Err(error) => Err(error),
    }
}

#[cfg(test)]
mod tests;
