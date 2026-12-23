//! Prepare bounded questions from retained native evidence. This module never opens a source or grants admission.

use super::{
    FOCUSED_COOLDOWN_SECONDS, RouteBindings,
    evidence::resolve_optional_evidence,
    refusals::LACKS_PERMISSION,
    routes::{PlanningPosition, PlanningQuestionCursor, RouteBinding},
};
use crate::collector::delivery::recovery::RecoveryStore;
use crate::collector::diagnostics::defer_question;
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
use culprit_protocol::{ActivityCondition, collector_fleet::MAX_FLEET_TARGETS};
use std::{
    collections::{BTreeMap, BTreeSet},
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
    let finished = CancellationToken::new();
    let work = async {
        let result = bounded(backend, journal, outbox, recovery, targets, bindings, &stopped).await;
        finished.cancel();
        result
    };
    let relay = async {
        tokio::select! { biased;
            _ = cancellation.cancelled() => stopped.cancel(),
            _ = tokio::time::sleep(PLANNING_TIME) => stopped.cancel(),
            _ = finished.cancelled() => {},
        }
    };
    // Cancel read-only recovery work through its owner. A cache commit already begun is awaited, never dropped
    // to satisfy a planner timer; there is no detached cancellation task or native source future here.
    let (result, ()) = tokio::join!(work, relay);
    match result {
        Ok(_) if cancellation.is_cancelled() => Ok(Vec::new()),
        result => result,
    }
}

async fn bounded(
    backend: &dyn FleetBackend<BuiltinCaptureFiles>,
    journal: &FleetJournal,
    outbox: &mut Outbox,
    recovery: Option<&dyn RecoveryStore<NativeRange>>,
    targets: &[FleetTarget],
    bindings: &RouteBindings,
    cancellation: &CancellationToken,
) -> Result<Vec<PreparedInvestigation>> {
    let mut prepared = Vec::new();
    let mut seen = BTreeSet::new();
    let mut populations = BTreeSet::new();
    let mut routes = BTreeMap::new();
    let position = bindings.planning_position();
    let mut cursor = position.checkpoint;
    let mut offset = position.episode;
    let mut resume_target = position.target;
    let mut resume_question = position.question;
    let mut scanned = 0;
    let mut questions = 0;
    let mut evidence = EvidencePlanner {
        backend,
        journal,
        recovery,
        cancellation,
        population_frames: BTreeMap::new(),
        execution_owners: BTreeMap::new(),
    };
    for _ in 0..MAX_CHECKPOINTS_PER_PASS {
        if cancellation.is_cancelled() {
            break;
        }
        let page = outbox.diagnostic_checkpoints(DIAGNOSTIC_CONTROLLER_VERSION, cursor.as_deref(), 1).await?;
        let Some(checkpoint) = page.checkpoints.first() else {
            bindings.set_planning_position(PlanningPosition::default());
            break;
        };
        while offset < checkpoint.episodes.len() {
            if cancellation.is_cancelled() || scanned == MAX_EPISODES_PER_PASS || questions == MAX_QUESTIONS_PER_PASS {
                return Ok(prepared);
            }
            let episode = &checkpoint.episodes[offset];
            scanned += 1;
            let available = possible_questions(episode);
            if episode.has_owed_question() && !available.is_empty() {
                let selectors = available.iter().map(|question| question.selector()).collect::<Vec<_>>();
                let mut selected_resources = BTreeSet::new();
                'targets: for (target_index, target) in targets.iter().enumerate().skip(resume_target) {
                    if cancellation.is_cancelled() || questions == MAX_QUESTIONS_PER_PASS {
                        return Ok(prepared);
                    }
                    let Some(binding) = bindings.get(&target.id).filter(|binding| {
                        binding.matches_episode(&episode.scope) && binding.observed_after(episode.last_seen_at.as_str())
                    }) else {
                        continue;
                    };
                    if binding.budget(backend, target)?.is_none() {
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
                        if cancellation.is_cancelled() || questions == MAX_QUESTIONS_PER_PASS {
                            return Ok(prepared);
                        }
                        // Each inspected question pays before metadata or recovery work. The cursor only ensures
                        // fairness; native identity and admission are always checked again through their owners.
                        questions += 1;
                        let requested = question.selector();
                        bindings.set_planning_position(PlanningPosition {
                            checkpoint: cursor.clone(),
                            episode: offset,
                            target: target_index,
                            question: Some(PlanningQuestionCursor::after(episode, requested.clone())),
                        });
                        let requested_key = route_key(target, &requested)?;
                        if !routes.contains_key(&requested_key) {
                            routes.insert(
                                requested_key.clone(),
                                select_route(backend, target, &binding.revision, &requested)?,
                            );
                        }
                        if routes.get(&requested_key).is_none_or(Option::is_none) {
                            continue;
                        }
                        if let EpisodeQuestion::Followup(stage) = question
                            && matches!(
                                journal.focused_stage(&stage.key(&episode.id)?).await?,
                                Some(FocusedStage::Outstanding | FocusedStage::Completed)
                            )
                        {
                            continue;
                        }
                        let population_stage = if requested.requires_original_population() {
                            let stage =
                                requested.population_stage_key(&episode.first.capture_ref(), &binding.source.target)?;
                            if populations.contains(&stage)
                                || matches!(
                                    journal.focused_stage(&stage).await?,
                                    Some(FocusedStage::Outstanding | FocusedStage::Completed)
                                )
                            {
                                continue;
                            }
                            Some(stage)
                        } else {
                            None
                        };
                        let Some(focus) = evidence.focus(outbox, target, episode, binding, question.clone()).await?
                        else {
                            continue;
                        };
                        // A trigger without its own original token cannot consume a valid sibling's population.
                        if let Some(stage) = population_stage {
                            populations.insert(stage);
                        }
                        let focus_selector = focus.selector();
                        let selected_key = route_key(target, &focus_selector)?;
                        if !routes.contains_key(&selected_key) {
                            routes.insert(
                                selected_key.clone(),
                                select_route(backend, target, &binding.revision, &focus_selector)?,
                            );
                        }
                        let Some(route) = routes.get(&selected_key).and_then(Option::as_ref) else {
                            continue;
                        };
                        if let Some(candidate) =
                            evidence.question(outbox, target, route, episode, binding, *focus).await?
                            && seen.insert(candidate.intent.episode_stage_key()?)
                        {
                            if bindings.refusals.covers(&candidate.job.family, &candidate.route_revision) {
                                defer_question(outbox, &candidate.intent, LACKS_PERMISSION).await?;
                                continue;
                            }
                            prepared.push(candidate);
                            break 'targets;
                        }
                    }
                    bindings.set_planning_position(PlanningPosition {
                        checkpoint: cursor.clone(),
                        episode: offset,
                        target: target_index + 1,
                        question: None,
                    });
                    // One saved route owns each physical resource question. Refusal never probes its aliases.
                }
            }
            if cancellation.is_cancelled() {
                return Ok(prepared);
            }
            offset += 1;
            resume_target = 0;
            resume_question = None;
            bindings.set_planning_position(PlanningPosition::at_episode(cursor.clone(), offset));
            tokio::task::yield_now().await;
        }
        cursor = page.next_cursor;
        offset = 0;
        resume_target = 0;
        resume_question = None;
        bindings.set_planning_position(PlanningPosition::at_episode(cursor.clone(), 0));
        if cursor.is_none() {
            break;
        }
    }
    Ok(prepared)
}

fn possible_questions(episode: &DiagnosticEpisode) -> Vec<EpisodeQuestion<'_>> {
    primary_questions(episode)
        .into_iter()
        .flatten()
        .map(EpisodeQuestion::Primary)
        .chain(episode.source_read_admission_order().into_iter().map(EpisodeQuestion::Followup))
        .collect()
}

fn primary_questions(episode: &DiagnosticEpisode) -> [Option<RecipeSelector>; MAX_PRIMARY_STAGES_PER_EPISODE] {
    if let Some(selector) = episode.signal.recorded_execution_selector() {
        return [Some(selector), None];
    }
    match &episode.signal {
        DiagnosticSignal::LockWait { .. } => [Some(RecipeSelector::Focused(FocusedRecipeKind::Blocking)), None],
        DiagnosticSignal::Activity { condition: ActivityCondition::LongRunning, .. } => {
            crate::collector::diagnostics::long_running_selectors().map(Some)
        }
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
    if selector.requires_original_population()
        && crate::collector::diagnostics::long_running_question(&recipes, &target.subject).as_ref() != Some(selector)
    {
        return Ok(None);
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
            Some(FocusedStage::Cancelled { key }) if key == intent.key()? => return Ok(None),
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
        let job = crate::collector::fleet::schedule::focused_job(&intent, target, FOCUSED_COOLDOWN_SECONDS)?;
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
