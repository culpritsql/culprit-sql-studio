//! What the report of an incident says about an answer to one of an engine's questions. Only the owner of the answer
//! knows that.
//!
//! The host opens the saved captures again, checks their rows and compares them with the answer. Then it asks the owner
//! with what is left of them. A collector never asks this, so it isn't part of
//! [`OwnAnswers`](crate::own_followups::OwnAnswers).

use crate::{
    DiagnosticEvidenceRef,
    activity::ActivityFrameEvidence,
    derived_diagnosis::explanation::IncidentExplanation,
    own_followups::{AnswersQuestion, FollowupHost, OwnAnswers},
};
use culprit_model::{Result, Roster};

/// A host that writes reports about incidents.
pub trait ReportHost: FollowupHost {
    type Original<'r>: ReopenedCapture<'r, Self>;
}

/// A report that can show who was there when a capture of sessions was read.
pub trait ReportsSessions: ReportHost {
    /// Everybody in the capture. They fit each other and what the read recorded about itself, and their engine is
    /// installed. Anything else is refused.
    fn with_sessions<T>(
        capture: Self::Original<'_>,
        roster: &Roster,
        read: impl FnOnce(&ActivityFrameEvidence<'_, Self::Activity, Self::Capture>) -> Result<T>,
    ) -> Result<T>;
}

/// A cached plan reopened by the host for an incident explanation.
pub struct ReopenedCachedPlan<'a, Fact, PlanFacts: culprit_model::plan::NativePlanFacts> {
    pub fact: Option<&'a Fact>,
    pub view: Option<culprit_model::engine_access::PlanView<'a, PlanFacts>>,
    pub limitations: Vec<crate::reports::cached_plans::CachedPlanLimitation>,
}

/// A report host that can reopen a cached plan record and lend its parsed view.
pub trait ReportsCachedPlans: ReportHost {
    type PlanFacts: culprit_model::plan::NativePlanFacts;

    fn operational_row(record: &Self::Record) -> Option<&<Self::Capture as crate::own_rows::HostSource>::Row>
    where
        Self::Capture: crate::own_rows::HostSource;

    fn with_cached_plan<T>(
        source: &Self::Capture,
        record: &Self::Record,
        roster: &Roster,
        read: impl FnOnce(ReopenedCachedPlan<'_, Self::Fact, Self::PlanFacts>) -> Result<T>,
    ) -> Result<T>;
}

/// A saved capture that the host has opened again. Its rows are checked.
pub trait ReopenedCapture<'r, Host: FollowupHost>: Copy {
    fn source(self) -> &'r Host::Capture;

    /// Whether every row that was asked for could be read.
    fn is_complete(self) -> bool;

    /// The row with this receipt, or `None` if it can't be read anymore. A receipt from another capture is refused.
    fn record(self, reference: &DiagnosticEvidenceRef) -> Result<Option<&'r Host::Record>>;

    /// The rows that can still be read, each with its receipt.
    fn rows(self) -> Result<Vec<(DiagnosticEvidenceRef, &'r Host::Record)>>;
}

/// One question to the incident. It has no answer while it's open, and none if the capture of its answer is gone.
pub type AskedQuestion<'r, Proof, Answer> = (&'r Proof, Option<&'r Answer>);

/// Everything that an answer can be explained with.
pub struct Reopened<'r, Host: ReportHost, Proof, Answer> {
    /// What justified the question.
    pub proof: &'r Proof,
    /// The capture that the answer was read from.
    pub read: Host::Original<'r>,
    /// What was asked about the incident, the oldest question first. An engine sees only its own.
    pub questions: Vec<AskedQuestion<'r, Proof, Answer>>,
    /// Every capture that the report has. [`Self::captures_for`] finds those of one question.
    pub captures: &'r [Host::Original<'r>],
    pub roster: &'r Roster,
}

impl<'r, Host: ReportHost, Proof, Answer> Reopened<'r, Host, Proof, Answer> {
    /// Every capture that was read for this question, also those that belong to other incidents.
    pub fn captures_for<Question: Copy>(&self, question: Question) -> impl Iterator<Item = Host::Original<'r>>
    where
        Host::Capture: AnswersQuestion<Question>,
    {
        self.captures.iter().copied().filter(move |capture| capture.source().was_asked(question))
    }

    /// The same for the owner of the answer. `own_proof` and `own_answer` say what belongs to it.
    pub fn for_owner<OwnProof, OwnAnswer>(
        &self,
        proof: &'r OwnProof,
        own_proof: impl Fn(&'r Proof) -> Option<&'r OwnProof>,
        own_answer: impl Fn(&'r Answer) -> Option<&'r OwnAnswer>,
    ) -> Reopened<'r, Host, OwnProof, OwnAnswer> {
        let own = |&(proof, answer): &AskedQuestion<'r, Proof, Answer>| {
            Some((own_proof(proof)?, answer.and_then(&own_answer)))
        };
        Reopened {
            proof,
            read: self.read,
            questions: self.questions.iter().filter_map(own).collect(),
            captures: self.captures,
            roster: self.roster,
        }
    }
}

/// How the owner of an answer explains it in the report of its incident.
pub trait ExplainsAnswers<Host: ReportHost>: OwnAnswers<Host> {
    /// Nothing at all, if what the words rest on can't be read anymore.
    fn explain(
        answer: &Self::Answer,
        reopened: &Reopened<'_, Host, Self::Proof, Self::Answer>,
    ) -> Result<IncidentExplanation>;
}
