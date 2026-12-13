//! Immutable targeted questions and source-issued cost approvals. Structural validity is never native admission.
#[cfg(test)]
export_bindings!(RecipeCostReceipt, DiagnosticInvestigationIntent, DiagnosticInvestigationLineage,);

use super::{
    CollectionDescription, CollectionRequest, Deserialize, DiagnosticEpisode, DiagnosticFocus, Error,
    FocusedRecipeKind, ReadWorkMetrics, RecipeDescriptor, RecipeExecutionAdmission, RecipeSelector, Result, Serialize,
    SourceReadExecutionScope, SourceReadFocus, SourceReadQuestion, TS, source_read,
};
use crate::telemetry::valid_key;
use culprit_model::ComponentVersion;
use culprit_model::{error_detail::CollectionStop, plan::digest, valid_digest};
use culprit_mssql::resources::session_read::NativeReadSettlement;
use culprit_protocol::RecipePurpose;
use culprit_protocol::{CollectionBudget, CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef};
mod admission;
mod execution;
mod retained;
mod scope;
pub use execution::{DiagnosticExecutionBinding, DiagnosticSharedOwner};
pub use scope::RecipeCostScope;

/// Approval issued by the selected source registration for one measured native context and exact tested budget.
/// Before native admission, the caller must authenticate `evidence` and run that registration's pure verifier
/// against the recovered native artifact. Client read metrics alone establish neither native cost nor safety.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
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

/// One immutable focused question for an episode. Route/admission ownership stays with the scheduler.
/// The selected registration's authenticated cost verifier remains mandatory even when every relation here matches.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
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

impl DiagnosticInvestigationIntent {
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
            return Err(culprit_model::locate_error!(invalid()));
        }
        hash(&("diagnostic-investigation-intent-v1", self))
    }

    /// New baselines, recipe versions and revisions cannot create competing outstanding work for this same stage.
    pub fn episode_stage_key(&self) -> Result<String> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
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
        return Err(culprit_model::locate_error!(invalid()));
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

fn hash(value: &impl Serialize) -> Result<String> {
    serde_json::to_vec(value).map(|bytes| digest(&bytes)).map_err(|_| culprit_model::locate_error!(invalid()))
}

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

impl RecipeSelector {
    pub fn requires_original_population(&self) -> bool {
        matches!(self, RecipeSelector::Focused(FocusedRecipeKind::Mssql(kind)) if culprit_mssql::focused_recipe::requires_original_population(*kind))
    }
    /// The exact original capture and execution target identify the stage across revisions and restarts.
    pub fn population_stage_key(
        &self,
        original: &DiagnosticCaptureRef,
        execution_target: &CollectionTarget,
    ) -> Result<String> {
        if !self.requires_original_population() || !original.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        hash(&("diagnostic-activity-population-stage-v1", original, self, execution_target.telemetry_id()?))
    }
}
