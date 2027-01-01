//! Why nobody asks a question, or why it has no answer.
//!
//! The polls, the search for questions and the queue each find reasons of their own, and an incident gives only one for a
//! question. If one took back what another found, every poll would add a revision that says nothing new. So the order
//! is here, and all of them read it.
use super::DiagnosticAnalysisIssue;
use crate::DiagnosticAnalysisStatus;
use culprit_model::{ErrorCode, UtcInstant, error::SourceRefusal};

#[cfg(test)]
mod tests;

impl DiagnosticAnalysisIssue {
    /// Whether the same question can still get its answer: the server answered that it won't do this read, and someone can
    /// change what the refusal names. Or this try broke a rule or found a load that was too high, and the collector tries
    /// again by itself. That isn't so for one whose read failed or whose evidence is gone. A new reason has to be decided
    /// here.
    pub fn may_be_asked_again(&self) -> bool {
        match self {
            Self::Refused { refusal } => !refusal.is_final(),
            Self::NotPlanned { .. } | Self::PutOff { .. } => true,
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
            | Self::BudgetExhausted
            | Self::Unsupported
            | Self::EvidenceUnavailable
            | Self::ConnectionUnproven
            | Self::NoRoute
            | Self::AskedByAnother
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
    fn is_tried_again(&self) -> bool {
        matches!(self, Self::NotPlanned { .. } | Self::PutOff { .. })
    }

    /// When the trouble was last seen, if nobody knows whether the server has run through since then. The same question has
    /// an answer that counts only after the trouble was seen again.
    pub fn waits_for_a_look_after(&self) -> Option<&UtcInstant> {
        match self {
            Self::Refused { refusal: SourceRefusal::UnprovenRun { seen_at, .. } } => Some(seen_at),
            _ => None,
        }
    }

    /// How many answers to the question didn't count, because nobody knows whether they are from the run of the trouble.
    pub fn unproven_answers(&self) -> u32 {
        match self {
            Self::Refused { refusal } => refusal.unproven_answers(),
            _ => 0,
        }
    }

    /// Whether the question goes on after its incident is over. That is so only if its tries are counted, because then
    /// they end soon. A server can be busy for hours, and it can refuse a question for ever.
    pub fn outlives_its_incident(&self) -> bool {
        matches!(self, Self::NotPlanned { .. })
    }

    /// Whether the incident goes on saying this while the question is asked again. It tells why a try had no answer, and
    /// that is still all that anybody knows. The others tell why nobody asks, which ends when somebody does. A new reason
    /// has to be decided here.
    fn stays_while_asked(&self) -> bool {
        match self {
            Self::PutOff { .. }
            | Self::Refused { .. }
            | Self::SourceUnavailable { .. }
            | Self::NotPlanned { .. }
            | Self::BudgetExhausted
            | Self::Interrupted => true,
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
            | Self::Unsupported
            | Self::EvidenceUnavailable
            | Self::ConnectionUnproven
            | Self::NoRoute
            | Self::AskedByAnother
            | Self::Capacity => false,
        }
    }

    /// Whether it tells a reader nothing that `earlier` didn't. What was measured is new each time, and says the same.
    pub fn repeats(&self, earlier: &Self) -> bool {
        match (self, earlier) {
            (Self::PutOff { load }, Self::PutOff { load: before }) => load.repeats(before),
            (Self::Refused { refusal }, Self::Refused { refusal: before }) => refusal.repeats(before),
            (now, before) => now == before,
        }
    }

    /// Whether a question that has no answer yet says the same with both reasons. That its turn is still to come says no
    /// more than that the answer does.
    pub(crate) fn leave_the_same_open(before: Option<&Self>, now: Option<&Self>) -> bool {
        let [before, now] = [before, now].map(|reason| reason.filter(|reason| **reason != Self::Queued));
        match (before, now) {
            (Some(before), Some(now)) => now.repeats(before),
            (before, now) => before.is_none() && now.is_none(),
        }
    }

    /// What the incident goes on saying about a question that is asked now.
    pub fn while_asked(known: Option<&Self>) -> Option<Self> {
        known.filter(|known| known.stays_while_asked()).cloned()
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
            | Self::AskedByAnother
            | Self::GivenUp { .. }
            | Self::Refused { .. }
            | Self::Capacity => true,
            Self::SourceUnavailable { .. } => self.may_be_asked_again(),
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
    /// no reason back that lasts. Nor does it take back a load that put the question off, if it only finds that its turn
    /// comes later.
    pub fn after_poll(known: Option<&Self>, found: Self) -> Self {
        let only_waits = matches!(found, Self::Queued | Self::NoGapBetweenPolls);
        let stays = |known: &&Self| known.outlasts_polls() || only_waits && matches!(known, Self::PutOff { .. });
        known.filter(stays).cloned().unwrap_or(found)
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
