//! The signals that only one engine has.
//!
//! A signal opens a case and carries it on. The shared part of a case asks the signal and never which engine it is.

use crate::incident_limit::Trouble;
use culprit_model::{
    ActivityKey, Counter, Result,
    i18n::{CatalogKey, Message, MessageValue},
    message,
};
use culprit_protocol::{
    DiagnosticLifecycle,
    activity::{ActivityFrameEvidence, ActivityLock, ActivityPoint, NativeSessionDetails, RequestPoint},
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::explanation::IncidentExplanation,
    diagnostic_revision::AfterRestart,
    diagnostic_scope::DiagnosticScope,
    own_focus::SeenByRead,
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

/// The row in which a poll saw the request of a case, beside all the others of that poll.
pub struct SeenInPoll<'a, N, L, Source> {
    pub frame: &'a ActivityFrameEvidence<'a, RequestPoint<N, L>, Source>,
    pub request: &'a RequestPoint<N, L>,
}

impl<N, L, Source> Clone for SeenInPoll<'_, N, L, Source> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<N, L, Source> Copy for SeenInPoll<'_, N, L, Source> {}

impl<N, L, Source> SeenInPoll<'_, N, L, Source> {
    /// See [`waited`].
    pub fn waited(&self, sentence: CatalogKey<'static>) -> Option<Message> {
        waited(self.request, sentence)
    }
}

/// What the session of a request waited for, for how long, and what the server calls that. `sentence` takes `session`,
/// `timed`, `time` and `wait`. `None` if the poll recorded no wait with a name.
pub fn waited<S, L>(request: &ActivityPoint<S, L>, sentence: CatalogKey<'static>) -> Option<Message> {
    let wait = request.wait.as_ref()?;
    let native = wait.native_type.as_deref()?;
    let (timed, time) = measured(wait.elapsed_ms);
    let session = request.key.session.id.as_str();
    Some(Message::catalog(
        sentence,
        &[("session", session.into()), ("timed", timed), ("time", time), ("wait", native.into())],
    ))
}

/// Whether the server measured a time, and the time. One that nobody measured stays out of the sentence and is never
/// shown as zero.
pub fn measured(elapsed: Option<Counter>) -> (MessageValue, MessageValue) {
    match elapsed {
        Some(elapsed) => (MessageValue::keyword("yes"), MessageValue::Duration(elapsed.get() as f64)),
        None => (MessageValue::keyword("no"), MessageValue::Text(String::new())),
    }
}

/// What an engine says about a signal of its own that no answer has explained.
pub enum OwnWords {
    /// `waited` is what the request waited for, if a poll shows that. Who it was, who blocked it, and that the cause is
    /// unknown is said for every engine. `action` is what a person can do without the answer.
    AroundTheWait { waited: Option<Message>, action: Message },
    /// All there is to say, so nobody adds to it.
    Whole(Box<IncidentExplanation>),
}

impl OwnWords {
    /// The explanation if no poll says who the request belonged to.
    pub fn alone(self, case: Unexplained<'_>) -> IncidentExplanation {
        match self {
            Self::AroundTheWait { waited, action } => IncidentExplanation {
                victim_summary: waited,
                limitations: vec![case.cause()],
                action: Some(action),
                ..IncidentExplanation::default()
            },
            Self::Whole(words) => *words,
        }
    }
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
    /// What there is to say while no answer has explained the case. `seen` is `None` if no poll shows the request, or if
    /// that poll can't be read any more.
    fn unanswered<N: NativeSessionDetails, L: ActivityLock, Source>(
        &self,
        case: Unexplained<'_>,
        seen: Option<SeenInPoll<'_, N, L, Source>>,
    ) -> Result<OwnWords>;
    /// What the login needs before the server answers the question about this signal.
    fn missing_right(&self) -> Option<Message>;
}
