//! Immutable targeted questions and source-issued cost approvals. Structural validity is never native admission.
#[cfg(test)]
export_bindings!(DiagnosticInvestigationIntent, DiagnosticInvestigationLineage,);

use super::{
    CollectionDescription, CollectionRequest, Deserialize, DiagnosticEpisode, DiagnosticFocus, Error, RecipeDescriptor,
    RecipeExecutionAdmission, RecipeSelector, Result, Serialize, SourceReadExecutionScope, SourceReadFocus,
    SourceReadQuestion, TS,
};
use culprit_model::{ComponentVersion, Digest, OriginalDigest};
use culprit_model::{error_detail::CollectionStop, valid_digest};
use culprit_protocol::{CollectionBudget, CollectionTarget, DiagnosticCaptureRef};
use culprit_protocol::{RecipePurpose, collector_diagnostics::WholePoll};
mod admission;
mod execution;
mod retained;
mod scope;
mod settlement;
pub use execution::DiagnosticSharedOwner;
pub use scope::RecipeCostScope;

/// One immutable focused question for an episode. Route/admission ownership stays with the scheduler.
/// The selected registration's authenticated cost verifier remains mandatory even when every relation here matches.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
pub struct DiagnosticInvestigationIntent {
    pub episode_id: String,
    pub episode_revision: culprit_protocol::EpisodeRevision,
    pub focus: DiagnosticFocus,
    /// Only a shared resource needs a second original beyond the participant's receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub shared_owner: Option<Box<culprit_protocol::DiagnosticEvidenceRef>>,
    pub qualification: RecipeExecutionAdmission,
}

/// Owner-written provenance retained before source authentication or description. The complete admitted question
/// stays available even when the request/native header carries only its original capture association.
/// It records structural provenance, never permission to dispatch or a replacement for the source's verifier.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
pub struct DiagnosticInvestigationLineage {
    pub intent_key: Digest,
    pub intent: DiagnosticInvestigationIntent,
}

impl DiagnosticInvestigationIntent {
    /// Structural validity is suitable for durable storage; it cannot authorize a provider or authenticate evidence.
    pub fn is_valid(&self) -> bool {
        valid_digest(&self.episode_id)
            && self.focus.is_valid()
            && self.qualification.is_valid()
            && self.qualification.purpose().serves(RecipePurpose::Investigation)
            && self.focus.selector() == self.qualification.selector()
            && self.matches_qualified_focus()
    }

    pub fn key(&self) -> Result<String> {
        self.id().map(Digest::into_string)
    }

    fn id(&self) -> Result<Digest> {
        Digest::id(&self.versioned()?).map_err(|_| culprit_model::locate_error!(invalid()))
    }

    /// Covers every digest that the question holds, so one whose rows were exchanged has another proof.
    pub fn proof(&self) -> Result<OriginalDigest> {
        culprit_protocol::capture_digest(&self.versioned()?).map(Into::into)
    }

    fn versioned(&self) -> Result<(&'static str, &Self)> {
        if !self.is_valid() {
            return Err(culprit_model::locate_error!(invalid()));
        }
        Ok(("diagnostic-investigation-intent-v2", self))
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

    /// The lookups that go beside this main question of the incident, each with its stage.
    pub fn lookups(&self, episode: &DiagnosticEpisode) -> Result<Vec<(RecipeSelector, String)>> {
        let (own, target) = (self.focus.selector(), self.qualification.scope().target());
        let questions = episode.primary_questions();
        if own.is_preliminary() || !questions.contains(&own) {
            return Ok(Vec::new());
        }
        let lookups = questions.into_iter().filter(RecipeSelector::is_preliminary);
        let stage =
            |lookup: &RecipeSelector| question_stage_key(&episode.id, QuestionStage::Native(lookup.clone()), &target);
        lookups.map(|lookup| stage(&lookup).map(|stage| (lookup, stage))).collect()
    }
}

pub(super) type QuestionStage =
    culprit_protocol::diagnostic_revision::QuestionStage<RecipeSelector, SourceReadQuestion>;
pub(super) use culprit_protocol::diagnostic_revision::question_stage_key;

fn invalid() -> Error {
    CollectionStop::InvalidPage.error()
}

impl RecipeSelector {
    /// The poll of which the question needs every row, and not only the one that it is about.
    pub fn whole_poll(&self) -> Option<WholePoll> {
        match self {
            Self::Focused(kind) => kind.rules().whole_poll,
            _ => None,
        }
    }

    /// Such a lookup gets one attempt beside the main question, and leaves that one's state alone.
    pub fn is_preliminary(&self) -> bool {
        matches!(self, Self::Focused(kind) if kind.rules().role == culprit_protocol::own_recipes::QuestionRole::Preliminary)
    }

    /// Whether the question is about everybody in the first poll, so it can be asked only once.
    pub fn requires_original_population(&self) -> bool {
        self.whole_poll() == Some(WholePoll::First)
    }
    /// The exact original capture and execution target identify the stage across revisions and restarts.
    pub fn population_stage_key(
        &self,
        original: &DiagnosticCaptureRef,
        execution_target: &CollectionTarget,
    ) -> Result<String> {
        culprit_protocol::diagnostic_revision::population_stage_key(
            self,
            self.requires_original_population(),
            original,
            execution_target,
        )
    }
}
