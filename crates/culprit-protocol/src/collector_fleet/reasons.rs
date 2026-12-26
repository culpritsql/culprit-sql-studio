//! Why nobody asks a question, or why it has no answer.
//!
//! The polls, the search for questions and the queue each find reasons of their own, and an incident gives only one for a
//! question. If one took back what another found, every poll would add a revision that says nothing new. So the order
//! is here, and all of them read it.
use super::DiagnosticAnalysisIssue;
use crate::DiagnosticAnalysisStatus;
use culprit_model::ErrorCode;

#[cfg(test)]
mod tests;

impl DiagnosticAnalysisIssue {
    /// Whether the same question can still get its answer: the server answered that it won't do this read, and someone can
    /// change what the refusal names. Or this try broke a rule, and the collector tries again by itself. That isn't so
    /// for one whose read failed or whose evidence is gone. A new reason has to be decided here.
    pub fn may_be_asked_again(&self) -> bool {
        match self {
            Self::Refused { .. } | Self::NotPlanned { .. } => true,
            Self::SourceUnavailable { code, .. } => {
                matches!(code, Some(ErrorCode::PermissionDenied | ErrorCode::Unsupported))
            }
            Self::Queued
            | Self::NoGapBetweenPolls
            | Self::PoolRests { .. }
            | Self::GivenUp { .. }
            | Self::CostUnqualified
            | Self::PolicyChanged
            | Self::MissingNativeIdentity { .. }
            | Self::NativeContextGone
            | Self::OnlyStatements
            | Self::SourceChanged
            | Self::PutOff { .. }
            | Self::BudgetExhausted
            | Self::Unsupported
            | Self::EvidenceUnavailable
            | Self::ConnectionUnproven
            | Self::NoRoute
            | Self::Interrupted
            | Self::Capacity => false,
        }
    }

    /// This reason for a question that nobody asks any more. What the server refused before stays the reason, because
    /// somebody can still change that.
    pub(crate) fn unless_refused(&self, before: Option<&Self>) -> Self {
        before.filter(|before| before.may_be_asked_again() && !before.is_tried_again()).unwrap_or(self).clone()
    }

    /// Whether the collector itself asks again after a pause. The reason changes once it gives up.
    pub fn is_tried_again(&self) -> bool {
        matches!(self, Self::NotPlanned { .. })
    }

    /// Whether the reason stays when a poll sees the same incident again, until somebody looks at the question itself. The
    /// others end by themselves, because the question's next turn may find what this one lacked.
    pub fn outlasts_polls(&self) -> bool {
        match self {
            Self::CostUnqualified
            | Self::PolicyChanged
            | Self::MissingNativeIdentity { .. }
            | Self::NativeContextGone
            | Self::OnlyStatements
            | Self::SourceChanged
            | Self::Unsupported
            | Self::EvidenceUnavailable
            | Self::ConnectionUnproven
            | Self::NoRoute
            | Self::GivenUp { .. }
            | Self::Capacity => true,
            Self::Refused { .. } | Self::SourceUnavailable { .. } => self.may_be_asked_again(),
            Self::Queued
            | Self::NoGapBetweenPolls
            | Self::PoolRests { .. }
            | Self::NotPlanned { .. }
            | Self::PutOff { .. }
            | Self::BudgetExhausted
            | Self::Interrupted => false,
        }
    }

    /// What the incident says after a poll that found `found`. A poll knows nothing new about the question, so it takes
    /// no reason back that lasts.
    pub fn after_poll(known: Option<&Self>, found: Self) -> Self {
        known.filter(|known| known.outlasts_polls()).cloned().unwrap_or(found)
    }

    /// Whether a look at the question itself found something that its incident doesn't say yet. A reason that ends by
    /// itself isn't worth a revision, because the next poll finds its own. Once the question is in the queue, that ends
    /// a reason that lasts.
    pub fn is_news(&self, known: Option<&Self>) -> bool {
        let ends_the_known = *self == Self::Queued && known.is_some_and(Self::outlasts_polls);
        known != Some(self) && (self.outlasts_polls() || ends_the_known)
    }
}

impl DiagnosticAnalysisStatus {
    /// Whether an answer came that lacks something. It's final, because nobody asks the same question again, so the
    /// incident goes on saying what was missing. Only the answer itself can lead to another question.
    pub fn has_partial_answer(self) -> bool {
        self == Self::Partial
    }

    /// What an incident says about its general question after a poll that found `found`. None if it stays as it was.
    pub fn reason_after_poll(
        self,
        known: Option<&DiagnosticAnalysisIssue>,
        found: DiagnosticAnalysisIssue,
    ) -> Option<DiagnosticAnalysisIssue> {
        (!self.has_partial_answer()).then(|| DiagnosticAnalysisIssue::after_poll(known, found))
    }
}
