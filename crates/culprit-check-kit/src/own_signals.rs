//! The signals that only one engine has.
//!
//! A signal opens a case and carries it on. The shared part of a case asks the signal and never which engine it is.

use crate::incident_limit::Trouble;
use culprit_model::{
    ActivityKey,
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::{
    DiagnosticLifecycle, collector_fleet::DiagnosticAnalysisIssue, derived_diagnosis::explanation::IncidentExplanation,
    diagnostic_revision::AfterRestart, diagnostic_scope::DiagnosticScope, own_focus::SeenByRead,
};

/// How the history of incidents names a signal.
#[derive(Clone, Debug, PartialEq)]
pub enum SignalName {
    /// The engine has a sentence of its own for it.
    Own(Message),
    /// The kind in the sentence that all engines share.
    Kind(&'static str),
}

/// The question that an engine asks first about a case with a signal of its own. The state of the case follows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GeneralQuestion {
    /// The row in which a poll saw the request says enough to ask it.
    AboutTheRequest,
    /// The same row is enough. The engine's own question about the request also asks what the others run who take part.
    AboutTheRequestAndOthers,
    /// The same row is enough. It asks what those run whom the poll saw take part: who holds the request up, or who used
    /// up what it waits for. All engines share this question.
    AboutThoseInvolved,
    /// It needs evidence that the engine read after the poll.
    AboutItsEvidence,
    /// Each question about it stands for itself.
    Nothing,
}

/// A case about a wait that no answer has explained.
#[derive(Clone, Copy, Debug)]
pub struct Unexplained<'a> {
    /// What stopped its question.
    pub issue: Option<&'a DiagnosticAnalysisIssue>,
    pub lifecycle: DiagnosticLifecycle,
}

impl Unexplained<'_> {
    /// That nobody knows the cause, and whether it can still become known.
    pub fn cause(self) -> Message {
        message!("view.case.unexplained.wait", end = self.end())
    }

    /// Whether the cause can still become known, for a sentence of the engine's own that says it is unknown.
    pub fn end(self) -> MessageValue {
        MessageValue::keyword(match (self.issue, self.lifecycle) {
            (Some(DiagnosticAnalysisIssue::NativeContextGone), _) => "unseen",
            (Some(issue), _) if issue.is_not_in_time() => "late",
            (_, DiagnosticLifecycle::Resolved) => "seen",
            _ => "open",
        })
    }
}

/// The signals of its own that an engine sees in a request which a poll showed.
pub trait SeesSignals<Request> {
    type Signal: OwnSignal;
    /// In the order in which their cases open.
    fn seen_in(request: &Request) -> Vec<Self::Signal>;
}

/// What an engine says about a signal of its own.
pub trait OwnSignal: Trouble {
    fn is_valid(&self) -> bool;
    /// The request that showed it.
    fn activity_key(&self) -> &ActivityKey;
    fn name(&self) -> SignalName;
    fn general_question(&self) -> GeneralQuestion;
    /// What it is about, if no poll shows that. It happened at one moment, so no poll can tell when it is over.
    fn seen_by_read(&self) -> Option<SeenByRead<'_>>;
    /// What becomes of it when the server is started again.
    fn after_restart(&self) -> AfterRestart;
    /// Whether an incident of this source can have it.
    fn fits_scope<Source>(&self, scope: &DiagnosticScope<Source>) -> bool;
    /// What there is to say while no answer has explained the case: at least that its cause is unknown, and what a person
    /// can do without the answer. `None` if the row in which a poll saw the request says it already.
    fn unanswered(&self, case: Unexplained<'_>) -> Option<IncidentExplanation>;
    /// What the login needs before the server answers the question about this signal.
    fn missing_right(&self) -> Option<Message>;
}
