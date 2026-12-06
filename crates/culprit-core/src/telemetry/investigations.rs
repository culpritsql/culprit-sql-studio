//! Immutable targeted questions and source-issued cost approvals. Structural validity is never native admission.
use super::diagnostics::positive;
use super::{
    CollectionBudget, CollectionDescription, CollectionRequest, CollectionStop, CollectionTarget, Deserialize,
    DiagnosticCaptureRef, DiagnosticEpisode, DiagnosticEvidenceRef, DiagnosticFocus, Error, FocusedRecipeKind,
    NativeReadSettlement, ReadWorkMetrics, RecipeDescriptor, RecipeExecutionAdmission, RecipePurpose, RecipeSelector,
    Result, Serialize, SourceReadExecutionScope, SourceReadFocus, SourceReadQuestion, TS, diagnostics, digest,
    source_read, valid_digest,
};
use crate::ComponentVersion;
use crate::telemetry::valid_key;
mod execution;
mod scope;
pub use execution::{DiagnosticExecutionBinding, DiagnosticSharedOwner};
pub use scope::RecipeCostScope;

/// Approval issued by the selected source registration for one measured native context and exact tested budget.
/// Before native admission, the caller must authenticate `evidence` and run that registration's pure verifier
/// against the recovered native artifact. Client read metrics alone establish neither native cost nor safety.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct RecipeCostReceipt {
    pub recipe_id: String,
    pub recipe_version: u32,
    /// Qualification names source work; an incident is required only by an investigation intent.
    pub purpose: RecipePurpose,
    pub selector: RecipeSelector,
    pub scope: RecipeCostScope,
    /// Exact native-reader/qualification authority identity supplied by the selected registration.
    pub component: ComponentVersion,
    pub tested_budget: CollectionBudget,
    /// An independently authenticated native-cost artifact, interpreted only by that source's pure verifier.
    pub evidence: DiagnosticEvidenceRef,
    /// Successful, settled client accounting for that experiment; it is not a native CPU/I/O measurement.
    pub read_metrics: ReadWorkMetrics,
}

impl RecipeCostReceipt {
    /// Validate bounded identity and accounting only. This does not authenticate or approve the native artifact.
    pub fn is_valid(&self) -> bool {
        valid_key(&self.recipe_id)
            && self.recipe_version > 0
            && self.selector.is_valid()
            && match self.purpose {
                RecipePurpose::Baseline => {
                    matches!(&self.scope, RecipeCostScope::NativeRead(_) | RecipeCostScope::SharedResource { .. })
                        && matches!(&self.selector,
                            RecipeSelector::Collection(collection) if !collection.is_local_output())
                }
                RecipePurpose::Investigation => self.investigation_selector_is_valid(),
            }
            && self.scope.is_valid()
            && self.scope.native_epoch().is_some()
            && self.scope.partition().is_qualified()
            && qualification_component_is_valid(&self.component)
            && self.tested_budget.validate().is_ok()
            && self.evidence.is_valid()
            && settled_accounting(&self.read_metrics, &self.tested_budget)
    }

    fn investigation_selector_is_valid(&self) -> bool {
        match (&self.scope, &self.selector) {
            (RecipeCostScope::NativeRead(_), selector) => {
                SourceReadQuestion::all().any(|question| *selector == question.selector())
            }
            (_, RecipeSelector::Focused(kind)) => kind.allows_cost_receipt(),
            _ => false,
        }
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        hash(&("recipe-cost-receipt-v2", self))
    }

    /// Check the declared context of the focused investigation without granting authority or live admission.
    pub fn matches_recipe(&self, recipe: &RecipeDescriptor) -> bool {
        self.is_valid()
            && self.recipe_id == recipe.id
            && self.recipe_version == recipe.version
            && recipe.purpose == self.purpose
            && recipe.selector == self.selector
            && recipe.subjects.iter().any(|subject| subject.accepts(&self.scope.subject()))
            && within(&self.tested_budget, &recipe.budget)
    }
}

/// One immutable focused question for an episode. Route/admission ownership stays with the scheduler.
/// The selected registration's authenticated cost verifier remains mandatory even when every relation here matches.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct DiagnosticInvestigationIntent {
    pub episode_id: String,
    pub episode_revision: String,
    pub recipe_id: String,
    pub recipe_version: u32,
    pub focus: DiagnosticFocus,
    pub execution: DiagnosticExecutionBinding,
    pub budget: CollectionBudget,
    pub qualification: RecipeExecutionAdmission,
}

/// Owner-written provenance retained before source authentication or description. The complete admitted question
/// stays available even when the request/native header carries only its original capture association.
/// It records structural provenance, never permission to dispatch or a replacement for the source's verifier.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct DiagnosticInvestigationLineage {
    pub intent_key: String,
    /// The admitted question stays immutable when a native header contains only a capture-level association.
    /// Public analytical metadata projects its opaque key, never this private original request or SQL.
    pub focus: DiagnosticFocus,
    pub episode_id: String,
    pub episode_revision: String,
    pub recipe_id: String,
    pub recipe_version: u32,
    pub budget: CollectionBudget,
    pub qualification: RecipeExecutionAdmission,
    pub execution: DiagnosticExecutionBinding,
}

impl DiagnosticInvestigationLineage {
    pub fn from_intent(intent: &DiagnosticInvestigationIntent) -> Result<Self> {
        Ok(Self {
            intent_key: intent.key()?,
            focus: intent.focus.clone(),
            episode_id: intent.episode_id.clone(),
            episode_revision: intent.episode_revision.clone(),
            recipe_id: intent.recipe_id.clone(),
            recipe_version: intent.recipe_version,
            budget: intent.budget.clone(),
            qualification: intent.qualification.clone(),
            execution: intent.execution.clone(),
        })
    }

    /// Reconstruct the exact retired intent using only the request's original question and this provenance.
    /// Parent/cost artifact authentication and selected-source authority remain separate caller-owned checks.
    pub fn reconstruct(&self, focus: &DiagnosticFocus) -> Result<DiagnosticInvestigationIntent> {
        if !valid_digest(&self.intent_key) || *focus != self.focus {
            return Err(crate::locate_error!(invalid()));
        }
        let intent = DiagnosticInvestigationIntent {
            episode_id: self.episode_id.clone(),
            episode_revision: self.episode_revision.clone(),
            recipe_id: self.recipe_id.clone(),
            recipe_version: self.recipe_version,
            focus: focus.clone(),
            budget: self.budget.clone(),
            qualification: self.qualification.clone(),
            execution: self.execution.clone(),
        };
        if intent.key()? != self.intent_key {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(intent)
    }

    /// Match immutable provenance, including the exact native accounting encoding, to the original question.
    pub fn matches_intent(&self, focus: &DiagnosticFocus, intent: &DiagnosticInvestigationIntent) -> bool {
        intent.key().is_ok_and(|expected| self.intent_key == expected && self.reconstruct(focus).is_ok())
    }

    /// The source authenticates its actual result scope separately. A capture-level native header cannot
    /// reconstruct or replace the exact original incident participant retained by this owner.
    pub fn intent_for_source(&self, source: &CollectionDescription) -> Result<DiagnosticInvestigationIntent> {
        let intent = self.reconstruct(&self.focus)?;
        if !intent.matches_result_source(source) {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(intent)
    }

    /// Match admitted owner metadata before any source exists. This grants no source or native authority.
    pub fn matches_request(&self, request: &CollectionRequest) -> bool {
        self.intent_for_request(request).is_ok()
    }

    pub(super) fn intent_for_request(&self, request: &CollectionRequest) -> Result<DiagnosticInvestigationIntent> {
        request.validate()?;
        let intent = self.reconstruct(&self.focus)?;
        if intent.budget != request.budget
            || intent.subject() != request.subject
            || intent.selection()? != request.selection
        {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(intent)
    }
}

impl DiagnosticInvestigationIntent {
    /// Assemble a structurally related question. The caller still owns parent/cost authentication, the selected
    /// source's pure verifier, durable scheduling and every live native admission/cancellation guard.
    pub fn new(
        episode: &DiagnosticEpisode,
        recipe: &RecipeDescriptor,
        focus: DiagnosticFocus,
        component: &ComponentVersion,
        caller_budget: &CollectionBudget,
    ) -> Result<Self> {
        let qualification = RecipeExecutionAdmission::for_recipe(recipe, &episode.scope, caller_budget)?;
        let value = Self {
            episode_id: episode.id.clone(),
            episode_revision: episode.revision.clone(),
            recipe_id: recipe.id.clone(),
            recipe_version: recipe.version,
            focus,
            execution: DiagnosticExecutionBinding::Database,
            budget: qualification.budget().clone(),
            qualification,
        };
        if !value.matches_admission(episode, recipe, component, caller_budget) {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(value)
    }

    /// Native execution approval is independent of the logical compilation dataset namespace. The caller
    /// authenticates the original basis and selected registration's cost artifact before any live work.
    pub fn new_source_read(
        episode: &DiagnosticEpisode,
        recipe: &RecipeDescriptor,
        focus: SourceReadFocus,
        execution: impl Into<SourceReadExecutionScope>,
        component: &ComponentVersion,
        caller_budget: &CollectionBudget,
    ) -> Result<Self> {
        let execution = execution.into();
        let qualification = RecipeExecutionAdmission::for_source_read(recipe, &execution, caller_budget)?;
        let value = Self {
            episode_id: episode.id.clone(),
            episode_revision: episode.revision.clone(),
            recipe_id: recipe.id.clone(),
            recipe_version: recipe.version,
            focus: DiagnosticFocus::SourceRead { focus: Box::new(focus) },
            execution: DiagnosticExecutionBinding::NativeRead { execution: Box::new(execution) },
            budget: qualification.budget().clone(),
            qualification,
        };
        if !value.matches_admission(episode, recipe, component, caller_budget) {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(value)
    }

    /// The caller authenticates the positive shared owner through the same outbox/recovery proof path as the parent.
    pub fn new_shared(
        episode: &DiagnosticEpisode,
        recipe: &RecipeDescriptor,
        focus: DiagnosticFocus,
        component: &ComponentVersion,
        caller_budget: &CollectionBudget,
        owner: DiagnosticSharedOwner<'_>,
    ) -> Result<Self> {
        let qualification = RecipeExecutionAdmission::for_shared(recipe, owner.source, caller_budget)?;
        let value = Self {
            episode_id: episode.id.clone(),
            episode_revision: episode.revision.clone(),
            recipe_id: recipe.id.clone(),
            recipe_version: recipe.version,
            focus,
            execution: DiagnosticExecutionBinding::Shared { owner: Box::new(owner.reference.clone()) },
            budget: qualification.budget().clone(),
            qualification,
        };
        if !value.matches_admission(episode, recipe, component, caller_budget)
            || !value.matches_shared_owner(owner.source, owner.row)
        {
            return Err(crate::locate_error!(invalid()));
        }
        Ok(value)
    }

    /// Structural validity is suitable for durable storage; it cannot authorize a provider or authenticate evidence.
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.episode_id)
            && super::diagnostics::positive(&self.episode_revision).is_some()
            && valid_key(&self.recipe_id)
            && self.recipe_version > 0
            && self.focus.is_valid()
            && self.qualification.is_valid()
            && self.qualification.purpose() == RecipePurpose::Investigation
            && self.focus.selector() == self.qualification.selector()
            && self.recipe_id == self.qualification.recipe_id()
            && self.recipe_version == self.qualification.recipe_version()
            && self.budget == *self.qualification.budget()
            && self.execution.matches_focus(self.qualification.scope(), &self.focus)
    }

    pub fn key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        hash(&("diagnostic-investigation-intent-v1", self))
    }

    /// New baselines, recipe versions and revisions cannot create competing outstanding work for this same stage.
    pub fn episode_stage_key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        if let Some(focus) = self.focus.population_participant() {
            // One native population belongs to this exact original capture, even if several incident rows
            // can justify it. Another trigger cannot spend the same population stage again after restart.
            return self
                .focus
                .selector()
                .population_stage_key(&focus.parent.capture_ref(), &self.qualification.scope().target());
        }
        if let DiagnosticFocus::SourceRead { focus } = &self.focus {
            return focus.stage_key(&self.episode_id);
        }
        question_stage_key(
            &self.episode_id,
            QuestionStage::Native(self.focus.selector()),
            &self.qualification.scope().target(),
        )
    }

    /// Revalidate the immutable question against current, authenticated context. A newer same-episode revision
    /// may still owe this analysis, including after recovery; rollback, replacement and terminal analysis fail.
    /// A true result still requires the selected registration's native-cost verifier and live admission guards.
    pub fn matches_admission(
        &self,
        episode: &DiagnosticEpisode,
        recipe: &RecipeDescriptor,
        component: &ComponentVersion,
        caller_budget: &CollectionBudget,
    ) -> bool {
        self.is_valid()
            && self.matches_episode(episode)
            && episode.needs_question(&self.focus)
            && recipe.is_valid()
            && self.qualification.matches_recipe(recipe)
            && recipe.admission.matches_component(component)
            && *component == *self.qualification.component()
            && within(&self.budget, caller_budget)
    }
}

pub(super) enum QuestionStage {
    Native(RecipeSelector),
    SourceRead { question: SourceReadQuestion, observation: source_read::ObservationOrdinal },
}
pub(super) fn question_stage_key(
    episode_id: &str,
    question: QuestionStage,
    target: &CollectionTarget,
) -> Result<String> {
    if !valid_digest(episode_id) {
        return Err(crate::locate_error!(invalid()));
    }
    match question {
        QuestionStage::Native(selector) => {
            hash(&("diagnostic-question-stage-v3", episode_id, selector, target.telemetry_id()?))
        }
        QuestionStage::SourceRead { question, observation } => match observation {
            source_read::ObservationOrdinal::Initial => {
                hash(&("diagnostic-source-question-stage-v1", episode_id, question, target.telemetry_id()?))
            }
            source_read::ObservationOrdinal::Continuation => {
                hash(&("diagnostic-source-question-continuation-v1", episode_id, question, target.telemetry_id()?))
            }
        },
    }
}

/// A package version alone cannot identify native reader changes across private builds.
pub fn qualification_component_is_valid(component: &ComponentVersion) -> bool {
    valid_key(&component.component)
        && component.version.as_deref().is_some_and(valid_key)
        && component.revision.as_deref().is_some_and(valid_key)
}

fn settled_accounting(metrics: &ReadWorkMetrics, budget: &CollectionBudget) -> bool {
    if !metrics.is_valid()
        || metrics.active_tasks != 0
        || metrics.native_session_work.as_ref().is_some_and(|work| work.settlement() != NativeReadSettlement::Quiescent)
        || metrics.untracked_tasks != 0
        || metrics.templates.is_empty()
        || metrics.templates.iter().any(|metric| metric.completed_tasks == 0 || metric.failures != 0)
    {
        return false;
    }
    let totals = metrics.templates.iter().try_fold((0u64, 0u64), |(queries, bytes), metric| {
        Some((
            queries.checked_add(u64::from(metric.completed_tasks))?,
            bytes.checked_add(metric.charged_value_bytes.parse::<u64>().ok()?)?,
        ))
    });
    totals.is_some_and(|(queries, bytes)| {
        queries <= u64::from(budget.max_queries) && bytes <= u64::from(budget.total_bytes)
    })
}

fn within(budget: &CollectionBudget, ceiling: &CollectionBudget) -> bool {
    budget.validate().is_ok() && ceiling.validate().is_ok() && budget.intersection(ceiling) == *budget
}

fn hash(value: &impl Serialize) -> Result<String> {
    serde_json::to_vec(value).map(|bytes| digest(&bytes)).map_err(|_| crate::locate_error!(invalid()))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

impl RecipeSelector {
    pub fn requires_original_population(&self) -> bool {
        matches!(self, RecipeSelector::Focused(FocusedRecipeKind::Mssql(kind)) if kind.requires_original_population())
    }
    /// The exact original capture and execution target identify the stage across revisions and restarts.
    pub fn population_stage_key(
        &self,
        original: &DiagnosticCaptureRef,
        execution_target: &CollectionTarget,
    ) -> Result<String> {
        if !self.requires_original_population() || !original.is_valid() {
            return Err(crate::locate_error!(invalid()));
        }
        hash(&("diagnostic-activity-population-stage-v1", original, self, execution_target.telemetry_id()?))
    }
}
