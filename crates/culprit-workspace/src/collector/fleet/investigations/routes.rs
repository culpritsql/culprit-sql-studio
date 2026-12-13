//! Fresh native observations bind a saved route only for this runner activation.

use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::locate_error;
use culprit_model::{error_detail::CollectionStop, time::ObservationBounds};
use culprit_protocol::{
    CollectionBudget, CollectionTarget, DiagnosticEvidenceRef, NativeSourceReadScope, SourcePartition, TelemetryStream,
};
use std::{collections::BTreeMap, sync::Mutex};

#[derive(Default)]
pub(in crate::collector::fleet) struct RouteBindings {
    routes: BTreeMap<String, RouteBinding>,
    planning: Mutex<PlanningPosition>,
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
    revision: String,
    selector: RecipeSelector,
}
impl PlanningQuestionCursor {
    pub fn after(episode: &DiagnosticEpisode, selector: RecipeSelector) -> Self {
        Self { episode: episode.id.clone(), revision: episode.revision.clone(), selector }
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
    pub revision: String,
    pub shared_owner: Option<DiagnosticEvidenceRef>,
}

impl RouteBinding {
    pub fn matches_scope(&self, scope: &RecipeCostScope) -> bool {
        scope.matches_source(&self.source)
    }

    pub fn matches_episode(&self, scope: &DiagnosticScope) -> bool {
        if let CollectionTarget::Shared(resource) = &self.source.target {
            return self.shared_owner.is_some()
                && self.source.is_partition_qualified()
                && self.source.observation.snapshot().is_some()
                && matches!(&scope.partition, SourcePartition::InstanceLocal { member: Some(member), .. }
                    if member == resource);
        }
        if scope.recorded_execution_selector().is_some() {
            return matches!(self.source.observation, SourceObservation::Snapshot { header: None, scope: None, .. })
                && DiagnosticScope::from_source(&self.source).is_ok_and(|current| current == *scope);
        }
        if matches!(&scope.population, DiagnosticPopulation::Source { .. }) {
            return SourceReadExecutionScope::context_from_source(&self.source).is_ok_and(|context| {
                if !context.has_qualified_local_owner()
                    || context.database_writable.is_none()
                    || context.target != scope.target
                {
                    return false;
                }
                match scope.partition {
                    // Historical logical data has no proven executor. Its independently qualified acquisition
                    // owner may route a new read without becoming that historical population's member/clock.
                    SourcePartition::Target => NativeSourceReadScope::from_context(&context).is_ok(),
                    SourcePartition::InstanceLocal { .. } => context.partition == scope.partition,
                }
            });
        }
        DiagnosticScope::from_source(&self.source).is_ok_and(|current| {
            current.native_epoch.is_some() && current.partition.is_qualified() && current.key().ok() == scope.key().ok()
        })
    }

    pub fn observed_after(&self, at: &str) -> bool {
        if self.shared_owner.is_some() || RouteBindings::recorded_baseline(&self.source) {
            return self
                .source
                .observation
                .snapshot()
                .is_some_and(|snapshot| ObservationBounds::new(at, &snapshot.observed_until).is_some());
        }
        SourceReadExecutionScope::context_from_source(&self.source)
            .is_ok_and(|context| ObservationBounds::new(at, &context.observed_until).is_some())
    }

    pub fn budget(
        &self,
        backend: &dyn super::super::FleetBackend<BuiltinCaptureFiles>,
        target: &FleetTarget,
    ) -> Result<Option<CollectionBudget>> {
        let schedule = target.schedules.iter().find(|schedule| {
            schedule.collection.collection() == self.source.observation.collection()
                && (self.shared_owner.is_some() || RouteBindings::accepts_source(&self.source))
        });
        let Some(schedule) = schedule else { return Ok(None) };
        let selected = backend
            .investigation_budget(&target.connection, &target.subject, schedule.collection.collection())?
            .unwrap_or_else(|| schedule.budget.clone());
        selected.validate()?;
        Ok(Some(selected))
    }
}

impl RouteBindings {
    /// Activity keeps its native frame authority. Source-only questions additionally need a known acquisition
    /// role; retained logical history must qualify that acquisition independently of its historical population.
    fn recorded_baseline(source: &CollectionDescription) -> bool {
        matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. })
            && DiagnosticScope::from_source(source).is_ok_and(|scope| scope.recorded_execution_selector().is_some())
    }
    pub fn accepts_source(source: &CollectionDescription) -> bool {
        let Ok(scope) = DiagnosticScope::from_source(source) else { return false };
        if Self::recorded_baseline(source) {
            return true;
        }
        let local_scope = scope.native_epoch.is_some() && scope.partition.is_qualified();
        let context = SourceReadExecutionScope::context_from_source(source);
        let acquired_history = matches!(source.observation, SourceObservation::QueryHistory(_))
            && context.as_ref().is_ok_and(|context| NativeSourceReadScope::from_context(context).is_ok());
        let native_authority = source.observation.activity().is_some()
            || context.is_ok_and(|context| context.has_qualified_local_owner() && context.database_writable.is_some());
        native_authority && (local_scope || acquired_history)
    }

    pub fn get(&self, target: &str) -> Option<&RouteBinding> {
        self.routes.get(target)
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
            RouteBinding { source: source.clone(), revision: revision.into(), shared_owner: None },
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
        let CollectionTarget::Shared(resource) = &source.target else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };
        let scope = RecipeCostScope::SharedResource {
            target: resource.clone(),
            partition: source.partition.clone(),
            source: source.source.clone(),
        };
        if !scope.matches_source(source)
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
            RouteBinding { source: source.clone(), revision: revision.into(), shared_owner: Some(owner) },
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
