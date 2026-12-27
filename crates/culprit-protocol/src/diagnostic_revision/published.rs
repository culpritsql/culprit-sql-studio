//! What everybody may read of a diagnostic revision. The archive's public row is written from these types and read back
//! into them, so nobody needs the private original to know an incident. A part that stays private is named here and
//! never shown.
use super::receipts::{InvestigationOriginals, QuestionOriginals};
use super::{DiagnosticInvestigationOutcome, DiagnosticReferences, EpisodeHistory, EpisodeRevision, RevisionEvidence};
use crate::{
    CollectionBudget, DiagnosticAncestryReference, DiagnosticCaptureRef, DiagnosticEvidenceRef, MAX_DIAGNOSTIC_INPUTS,
    SourceWorkState, collector_fleet::DiagnosticAttemptReceipt, recipes::BuiltinRecipeSafety,
    source_read::MAX_SOURCE_READ_STAGES,
};
use culprit_model::{
    ComponentVersion, OriginalDigest, Result, UtcInstant, error_detail::DeliveryProblem, locate_error, valid_digest,
};
use serde::{Deserialize, Serialize};

/// A part of the private original that its public copy leaves out.
#[derive(
    Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, culprit_model::EngineOwners,
)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum WithheldPart {
    /// The server and the database that the question was for.
    Target,
    /// What the server had said when the question came up.
    Proof,
    /// The same question in the words of the other incident that asked it.
    SharedQuestion,
    /// Why the question has no answer.
    Reason,
    Answer,
    /// The sessions and the wait that the investigation asks about.
    Focus,
    /// The database and the member that the investigation may read.
    Scope,
    /// What the trial of the read did, and where.
    Trial,
}

/// Rows that the revision has among its inputs, by their positions there. They say what a row was used for without naming
/// it twice.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(transparent)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct InputPositions(Vec<u32>);

impl InputPositions {
    pub fn among<'a>(
        inputs: &[DiagnosticEvidenceRef],
        rows: impl IntoIterator<Item = &'a DiagnosticEvidenceRef>,
    ) -> Result<Self> {
        let position = |row| inputs.iter().position(|input| input == row).and_then(|at| u32::try_from(at).ok());
        let positions = rows.into_iter().map(position).collect::<Option<_>>();
        positions.map(Self).ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }

    fn rows<'a>(&self, inputs: &'a [DiagnosticEvidenceRef]) -> Result<Vec<&'a DiagnosticEvidenceRef>> {
        let rows = self.0.iter().map(|at| inputs.get(*at as usize)).collect::<Option<_>>();
        rows.ok_or_else(|| locate_error!(DeliveryProblem::Integrity.error()))
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// How far a question got. The reason is a part of the original.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum PublishedQuestionState {
    Pending,
    Deferred,
    Collecting,
    Answered,
    Recovered,
    Stopped,
}

/// The question whose answer already shows what another one would read, and the row of that answer.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct ReusedContext<Question> {
    pub question: Question,
    pub reference: DiagnosticEvidenceRef,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PublishedQuestion<Question> {
    pub question: Question,
    pub focus_key: String,
    pub state: PublishedQuestionState,
    pub result: Option<DiagnosticCaptureRef>,
    /// The question of another incident that this answer belongs to.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub shared_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context_reuse: Option<ReusedContext<Question>>,
    /// The rows that the question started from.
    pub asked_from: InputPositions,
    /// The rows that the answer rests on.
    #[serde(default, skip_serializing_if = "InputPositions::is_empty")]
    pub answered_from: InputPositions,
    /// Proves the private original of this question, and nothing that is said here.
    pub content_sha256: OriginalDigest,
    pub withheld: Vec<WithheldPart>,
}

impl<Question> PublishedQuestion<Question> {
    fn holds_together(&self) -> bool {
        let is_answered = self.state == PublishedQuestionState::Answered;
        valid_digest(&self.focus_key)
            && self.shared_from.as_deref().is_none_or(valid_digest)
            && self.content_sha256.is_valid()
            && self.result.is_some() == is_answered
            && (is_answered || self.answered_from.is_empty() && self.shared_from.is_none())
    }

    fn originals<'a>(&'a self, inputs: &'a [DiagnosticEvidenceRef]) -> Result<QuestionOriginals<'a>> {
        Ok(QuestionOriginals {
            asked_from: self.asked_from.rows(inputs)?,
            result: self.result.as_ref(),
            answered_from: self.answered_from.rows(inputs)?,
        })
    }
}

/// On whose word a read was allowed.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum PublishedAdmission<Selector> {
    Measured { qualification_key: String, cost_evidence: Box<DiagnosticEvidenceRef> },
    BuiltinSafety { policy: Box<BuiltinRecipeSafety<Selector>>, original_scope_key: String },
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum PublishedExecution {
    Database,
    Shared { owner: Box<DiagnosticEvidenceRef> },
    NativeRead { execution_key: String },
}

/// Which question of which incident a capture or an investigation is for, and with which read it was asked.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PublishedLineage<Selector> {
    pub intent_key: String,
    pub episode_id: String,
    pub episode_revision: EpisodeRevision,
    pub recipe_id: String,
    pub recipe_version: u32,
    pub budget: CollectionBudget,
    pub component: ComponentVersion,
    pub admission: PublishedAdmission<Selector>,
    pub execution: PublishedExecution,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PublishedInvestigation<Selector> {
    pub key: String,
    pub lineage: PublishedLineage<Selector>,
    pub attempt: Option<DiagnosticAttemptReceipt>,
    pub source_work: SourceWorkState,
    pub outcome: DiagnosticInvestigationOutcome,
    /// The rows that the investigation asks about.
    pub asked_from: InputPositions,
    pub withheld: Vec<WithheldPart>,
}

impl<Selector> PublishedInvestigation<Selector> {
    fn originals<'a>(&'a self, inputs: &'a [DiagnosticEvidenceRef]) -> Result<InvestigationOriginals<'a>> {
        Ok(InvestigationOriginals {
            asked_from: self.asked_from.rows(inputs)?,
            shared_owner: match &self.lineage.execution {
                PublishedExecution::Shared { owner } => Some(owner),
                PublishedExecution::Database | PublishedExecution::NativeRead { .. } => None,
            },
            captured: self.outcome.captured(),
        })
    }
}

pub type PublishedEpisode<Source, Signal, Report, Question> =
    EpisodeHistory<Source, Signal, Report, Vec<PublishedQuestion<Question>>>;

/// The archive's digest of the public row proves this copy. It doesn't prove the private original, not even where the two
/// say the same. Only a reader who opened the original may call it proven.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct PublishedRevision<Source, Signal, Report, Question, Selector> {
    pub id: String,
    pub controller_version: u32,
    pub episode: PublishedEpisode<Source, Signal, Report, Question>,
    /// The step before it in the collector's journal. The episode knows which revision a reader has before this one.
    pub previous_revision: Option<EpisodeRevision>,
    pub inputs: Vec<DiagnosticEvidenceRef>,
    pub analyzed_at: UtcInstant,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub investigation: Option<Box<PublishedInvestigation<Selector>>>,
}

impl<Source, Signal, Report, Question, Selector> PublishedRevision<Source, Signal, Report, Question, Selector> {
    /// The parts that only the original has.
    pub fn withheld(&self) -> impl Iterator<Item = WithheldPart> {
        let questions = self.episode.source_reads.iter().flat_map(|question| &question.withheld);
        questions.chain(self.investigation.iter().flat_map(|investigation| &investigation.withheld)).copied()
    }

    /// The public copy can't repeat the digest of the original. What it can show is that none of its parts contradicts
    /// another one.
    fn holds_together(&self) -> bool {
        let episode = &self.episode;
        self.controller_version != 0
            && valid_digest(&self.id)
            && episode.holds_together()
            && self.inputs.len() <= MAX_DIAGNOSTIC_INPUTS
            && self.previous_revision == episode.revision.previous()
            && episode.told.is_valid(episode.revision)
            && episode.source_reads.len() <= MAX_SOURCE_READ_STAGES
            && episode.source_reads.iter().all(PublishedQuestion::holds_together)
            && match self.investigation.as_deref() {
                Some(event) => {
                    episode.investigation_event.as_ref() == Some(&event.key) && event.lineage.episode_id == episode.id
                }
                None => self.previous_revision.is_some() || episode.investigation_event.is_none(),
            }
    }

    /// Every original that the revision names, in the roles that the private original gives them.
    pub fn referenced_evidence(&self) -> Result<Vec<DiagnosticAncestryReference<'_>>>
    where
        Signal: DiagnosticReferences,
        Report: DiagnosticReferences,
    {
        if !self.holds_together() {
            return Err(locate_error!(DeliveryProblem::Integrity.error()));
        }
        let questions = self.episode.source_reads.iter().map(|question| question.originals(&self.inputs));
        let questions = questions.collect::<Result<Vec<_>>>()?;
        let investigation = self.investigation.as_deref().map(|event| event.originals(&self.inputs)).transpose()?;
        let mut walk = RevisionEvidence::from_inputs(&self.inputs)?;
        walk.visit(&self.episode, questions, investigation)?;
        walk.verified_links()
    }
}

#[cfg(test)]
mod tests;
