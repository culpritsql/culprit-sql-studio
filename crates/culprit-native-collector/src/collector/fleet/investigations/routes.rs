//! Fresh native observations bind a saved route only for this runner activation.

use super::{
    refusals::{Refusals, ServerRun},
    round_time::RoundTime,
    unreached::Unreached,
};
use crate::collector::{
    diagnostics::{Judged, Rejected},
    fleet::{admission_state::FocusedJob, work::WorkResult},
};
use culprit_core::telemetry::*;
use culprit_model::locate_error;
use culprit_model::{ErrorCode, Result};
use culprit_model::{error_detail::CollectionStop, time::ObservationBounds};
use culprit_protocol::{
    CollectionBudget, CollectionStatus, CollectionTarget, DiagnosticEvidenceRef, LocalResourceReadScope,
    NativeReadContext, QueryIdGeneration, SourcePartition, TelemetryStream, collector_fleet::DiagnosticAnalysisIssue,
    diagnostic_revision::RevisionEpisode, source_read::SameAs,
};
use std::{
    collections::BTreeMap,
    sync::{Mutex, PoisonError},
    time::Duration,
};

#[derive(Default)]
pub(in crate::collector::fleet) struct RouteBindings {
    routes: BTreeMap<String, RouteBinding>,
    pub(super) refusals: Refusals,
    planning: Mutex<PlanningPosition>,
    /// Which target gave the reason that an incident shows for one of its questions. Two connections to the same database
    /// can have different rights, and each would write its own reason over the one of the other with every poll.
    reasons: Mutex<BTreeMap<String, String>>,
    pub(super) unreached: Unreached,
    /// For the questions about the database that was just read.
    pub(super) planning_time: RoundTime,
    /// For the search through the incidents of all databases.
    pub(super) search_time: RoundTime,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(in crate::collector::fleet) struct PlanningPosition {
    pub checkpoint: Option<String>,
    pub episode: usize,
    pub target: usize,
    pub question: Option<PlanningQuestionCursor>,
}

impl PlanningPosition {
    pub fn at_episode(checkpoint: Option<String>, episode: usize) -> Self {
        Self { checkpoint, episode, target: 0, question: None }
    }
}

/// A fairness continuation for one exact recorded episode revision, never native admission or a stage key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(in crate::collector::fleet) struct PlanningQuestionCursor {
    episode: String,
    revision: culprit_protocol::EpisodeRevision,
    selector: RecipeSelector,
}
impl PlanningQuestionCursor {
    pub fn after(episode: &DiagnosticEpisode, selector: RecipeSelector) -> Self {
        Self { episode: episode.id.clone(), revision: episode.revision, selector }
    }
    pub fn offset(&self, episode: &DiagnosticEpisode, selectors: &[RecipeSelector]) -> usize {
        if self.episode != episode.id || self.revision != episode.revision {
            return 0;
        }
        // A removed question cannot stand in for the next question at its old numeric position.
        selectors.iter().position(|selector| *selector == self.selector).map_or(0, |position| position + 1)
    }
}

pub(in crate::collector::fleet) struct RouteBinding {
    pub source: CollectionDescription,
    /// When a follow-up last came back from this source.
    answered_until: Option<String>,
    pub revision: String,
    pub shared_owner: Option<DiagnosticEvidenceRef>,
}

impl RouteBinding {
    pub fn matches_scope(&self, scope: &RecipeCostScope) -> bool {
        self.source.matches_recipe_scope(scope) || self.found_the_server_of(scope)
    }

    /// Another read than the poll of everybody found this server, in the same run. A question about one of its requests
    /// can go there too.
    fn found_the_server_of(&self, scope: &RecipeCostScope) -> bool {
        matches!((scope, &self.source.target), (RecipeCostScope::Activity(polled), CollectionTarget::Shared(_))
            if polled.target == self.source.target && polled.partition == self.source.partition)
            && scope.is_valid()
            && self.source.is_partition_qualified()
    }

    /// The operational read of a server that found the way for an incident of one of its databases.
    pub fn owner_for(&self, episode: &DiagnosticEpisode) -> Option<&DiagnosticEvidenceRef> {
        self.shared_owner.as_ref().filter(|_| episode.scope.target != self.source.target)
    }

    pub fn matches_episode(&self, episode: &DiagnosticEpisode) -> bool {
        let scope = &episode.scope;
        if let CollectionTarget::Shared(resource) = &self.source.target {
            // Only the operational read of a server knows its databases. Another one finds the way for the server's own,
            // and the poll of everybody only for the requests that it saw.
            let finds_the_way = match self.source.observation.activity() {
                Some(_) => matches!(&scope.population, DiagnosticPopulation::Activity { .. }),
                None => self.source.observation.snapshot().is_some(),
            };
            return (self.shared_owner.is_some() || scope.target == self.source.target)
                && self.source.is_partition_qualified()
                && finds_the_way
                && matches!(&scope.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
                    if member == resource);
        }
        if RecordedExecutionFocus::selector_for_scope(scope).is_some() {
            return matches!(self.source.observation, SourceObservation::Snapshot { header: None, scope: None, .. })
                && self.source.diagnostic_scope().is_ok_and(|current| current.same_scope(scope));
        }
        // An activity poll has the scope of another population, but it knows the server that recorded this one.
        if !matches!(&scope.population, DiagnosticPopulation::Activity { .. }) {
            return self.source.source_read_context().is_ok_and(|context| {
                context.target == scope.target
                    && match scope.partition {
                        // Historical logical data has no proven executor. Its independently qualified acquisition
                        // owner may route a new read without becoming that historical population's member/clock.
                        // What a read saw at that moment has one, and planning compares the server with it.
                        SourcePartition::Target => {
                            scope.population.is_of_one_moment() && self.source.can_be_asked(&context)
                                || LocalResourceReadScope::for_question(SameAs::Database, &context).is_ok()
                                    && QueryIdGeneration::of_scope(scope).owner(&context.target).is_some()
                        }
                        SourcePartition::InstanceLocal { .. } => {
                            self.source.can_be_asked(&context)
                                && episode.history().can_ask_about_records(&context.partition)
                        }
                    }
            });
        }
        self.source.diagnostic_scope().is_ok_and(|current| {
            current.follows_sessions()
                && self
                    .source
                    .captured_range()
                    .is_ok_and(|poll| episode.history().can_ask_who_waits(&current, &poll.scope_id))
        })
    }

    /// Whether the way was found, or used, after the incident was seen for the last time.
    pub fn observed_after(&self, episode: &DiagnosticEpisode) -> bool {
        let reached = |until: &str| ObservationBounds::new(episode.last_seen_at.as_str(), until).is_some();
        if self.owner_for(episode).is_some() || RouteBindings::recorded_baseline(&self.source) {
            return self.source.observation.snapshot().is_some_and(|snapshot| reached(&snapshot.observed_until));
        }
        self.answered_until.as_deref().is_some_and(reached)
            || self.source.source_read_context().is_ok_and(|context| reached(&context.observed_until))
    }

    /// Whether a poll found this way, and a later regular read of the same server and role came back over it.
    pub fn stays_after(&self, read: &CollectionDescription) -> bool {
        self.source.observation.activity().is_some()
            && read.observation.activity().is_none()
            && !RouteBindings::recorded_baseline(read)
            && self.came_before(read).is_some()
    }

    /// What a later read of the same server says about itself.
    fn came_before(&self, read: &CollectionDescription) -> Option<NativeReadContext> {
        let (bound, current) = (self.source.source_read_context().ok()?, read.source_read_context().ok()?);
        current.matches_earlier_scope(&bound).then_some(current)
    }

    /// Whether a poll failed without a sign that another server may answer now. Such a sign is a server that can't be
    /// reached, whose database isn't available, that refuses the login, that runs another release or that differs from
    /// the one that this route found. A follow-up still compares the server itself before it asks.
    pub fn outlasts(&self, poll: &WorkResult) -> bool {
        let CollectionStatus::Incomplete(stopped) = poll.event.status else { return false };
        let failed_by_itself = match stopped {
            CollectionStop::SourceChanged | CollectionStop::DatabaseUnavailable | CollectionStop::NoConnection => false,
            CollectionStop::SourceUnavailable => matches!(
                poll.event.error_code,
                Some(ErrorCode::PermissionDenied | ErrorCode::QueryFailed | ErrorCode::Timeout)
            ),
            _ => true,
        };
        failed_by_itself && poll.source.as_ref().is_none_or(|found| self.leads_to_the_server_of(found))
    }

    /// Whether a finished poll of everybody reached the server that the operational read had found. Such a poll doesn't
    /// know the databases of that server, so it leaves the way as it is.
    pub fn is_confirmed_by(&self, poll: &WorkResult) -> bool {
        self.shared_owner.is_some()
            && poll.event.status == CollectionStatus::Complete
            && poll.source.as_ref().is_some_and(|found| self.leads_to_the_server_of(found))
    }

    /// Whether this read reached the same server, and since the same start.
    fn leads_to_the_server_of(&self, read: &CollectionDescription) -> bool {
        if self.shared_owner.is_some() {
            // The operational read found the way, and no poll has its scope.
            return self.came_before(read).is_some();
        }
        let (bound, found) = (self.source.diagnostic_scope(), read.diagnostic_scope());
        bound.is_ok_and(|bound| found.is_ok_and(|found| found.same_scope(&bound)))
    }

    pub fn budget(
        &self,
        backend: &dyn super::super::FleetBackend<BuiltinCaptureFiles>,
        target: &FleetTarget,
    ) -> Judged<Option<CollectionBudget>> {
        let schedule = target.schedules.iter().find(|schedule| {
            schedule.collection.collection() == self.source.observation.collection()
                && (self.shared_owner.is_some() || RouteBindings::accepts_source(&self.source))
        });
        let Some(schedule) = schedule else { return Ok(None) };
        let selected = backend
            .investigation_budget(&target.connection, &target.subject, schedule.collection.collection())?
            .unwrap_or_else(|| schedule.budget.clone());
        let broken = |_| Rejected::Rule(locate_error!(CollectionStop::InvalidPage.error(), "investigation.budget"));
        selected.validate().map_err(broken)?;
        Ok(Some(selected))
    }

    /// None as well if the budget breaks a rule. Planning says so in the incidents that it costs an answer.
    pub fn usable_budget(
        &self,
        backend: &dyn super::super::FleetBackend<BuiltinCaptureFiles>,
        target: &FleetTarget,
    ) -> Result<Option<CollectionBudget>> {
        match self.budget(backend, target) {
            Ok(budget) => Ok(budget),
            Err(Rejected::Rule(_)) => Ok(None),
            Err(Rejected::Failed(error)) => Err(error),
        }
    }
}

impl RouteBindings {
    /// Activity keeps its native frame authority. Source-only questions additionally need a known acquisition
    /// role; retained logical history must qualify that acquisition independently of its historical population.
    fn recorded_baseline(source: &CollectionDescription) -> bool {
        matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. })
            && source.diagnostic_scope().is_ok_and(|scope| RecordedExecutionFocus::selector_for_scope(&scope).is_some())
    }
    pub fn accepts_source(source: &CollectionDescription) -> bool {
        let Ok(scope) = source.diagnostic_scope() else { return false };
        if Self::recorded_baseline(source) {
            return true;
        }
        let local_scope = scope.follows_sessions();
        let context = source.source_read_context();
        let acquired_history = source.query_history().is_some_and(|history| {
            context.as_ref().is_ok_and(|context| {
                LocalResourceReadScope::for_question(SameAs::Database, context).is_ok()
                    && history.query_id_owner(&context.target).is_some()
            })
        });
        // A database is a primary or a replica, and a read has to say which. A whole server has no such role.
        let native_authority =
            source.observation.activity().is_some() || context.is_ok_and(|context| source.can_be_asked(&context));
        native_authority && (local_scope || acquired_history)
    }

    pub fn get(&self, target: &str) -> Option<&RouteBinding> {
        self.routes.get(target)
    }

    /// Whether this target may replace a reason that lasts. Nobody knows who gave it before the collector started.
    pub(super) fn gave_reason(&self, question: &str, target: &str) -> bool {
        let reasons = self.reasons.lock().unwrap_or_else(PoisonError::into_inner);
        reasons.get(question).is_none_or(|by| by == target)
    }

    /// Forgets all others once there are too many of them. Then each can be replaced once more.
    pub(super) fn remember_who_gave(&self, question: String, target: &str) {
        let mut reasons = self.reasons.lock().unwrap_or_else(PoisonError::into_inner);
        if reasons.len() >= culprit_protocol::MAX_DIAGNOSTIC_EPISODES {
            reasons.clear();
        }
        reasons.insert(question, target.into());
    }

    /// Nobody gave the reason that the incident shows now, so whoever finds another one may replace it.
    pub(super) fn forget_who_gave(&self, question: &str) {
        self.reasons.lock().unwrap_or_else(PoisonError::into_inner).remove(question);
    }

    /// False when this connection has given the same reason before, and has answered nothing in between.
    pub(super) fn remember_refusal(&mut self, job: &FocusedJob, issue: DiagnosticAnalysisIssue, now: Duration) -> bool {
        self.routes.get(&job.target).is_none_or(|binding| {
            self.refusals.remember(&job.family, &binding.revision, ServerRun::of(&binding.source), issue, now)
        })
    }

    /// Whether a poll found this server behind one of the saved connections.
    pub(super) fn leads_to(&self, server: &SourcePartition) -> bool {
        self.routes
            .values()
            .any(|binding| binding.source.diagnostic_scope().is_ok_and(|current| current.partition.same_member(server)))
    }

    /// Whether this server refused the same follow-up the last time that it was asked.
    pub(super) fn was_refused(&self, job: &FocusedJob) -> bool {
        self.get(&job.target).is_some_and(|binding| self.refusals.has(&job.family, &binding.revision))
    }

    /// Why this server didn't answer the same follow-up of an earlier incident, if that still holds.
    pub(super) fn refusal(&self, job: &FocusedJob) -> Option<&DiagnosticAnalysisIssue> {
        let binding = self.get(&job.target)?;
        self.refusals.answer(&job.family, &binding.revision, &ServerRun::of(&binding.source))
    }

    /// A follow-up that came back over the bound route says as well as a poll that the same source still answers there.
    /// So does the poll of everybody on a server whose operational read found the way.
    pub(super) fn answered(&mut self, target: &str, source: &CollectionDescription) {
        let Some(binding) = self.routes.get_mut(target) else { return };
        if let Some(current) = binding.came_before(source) {
            binding.answered_until = Some(current.observed_until);
        }
    }

    pub fn invalidate(&mut self, target: &str) {
        self.routes.remove(target);
    }

    pub fn observe(&mut self, target: &str, source: &CollectionDescription, revision: &str) -> Result<()> {
        if !Self::accepts_source(source)
            || revision.is_empty()
            || revision.len() > 256
            || revision.chars().any(char::is_control)
        {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.routes.insert(
            target.into(),
            RouteBinding {
                source: source.clone(),
                answered_until: None,
                revision: revision.into(),
                shared_owner: None,
            },
        );
        Ok(())
    }

    pub fn observe_shared(
        &mut self,
        target: &str,
        source: &CollectionDescription,
        owner: DiagnosticEvidenceRef,
        revision: &str,
    ) -> Result<()> {
        let scope = RecipeCostScope::from_shared(source)?;
        if !source.matches_recipe_scope(&scope)
            || !owner.is_valid()
            || owner.stream != TelemetryStream::OperationalSamples
            || source.captured_range()?.scope_id != owner.source_scope_id
            || revision.is_empty()
            || revision.len() > 256
            || revision.chars().any(char::is_control)
        {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        self.routes.insert(
            target.into(),
            RouteBinding {
                source: source.clone(),
                answered_until: None,
                revision: revision.into(),
                shared_owner: Some(owner),
            },
        );
        Ok(())
    }

    pub fn planning_position(&self) -> PlanningPosition {
        self.planning.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone()
    }

    pub fn set_planning_position(&self, position: PlanningPosition) {
        // This cursor supplies fairness only. It never supplies route identity, qualification or native permission.
        *self.planning.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = position;
    }
}
