//! The signals that only one engine has.
//!
//! A signal opens a case and carries it on. The shared part of a case asks the signal and never which engine it is.

use crate::{
    declared_incident::DeclaredIncident,
    incident_limit::{DeclaredTrouble, Trouble},
};
use culprit_model::{
    ActivityKey, Counter, Result,
    i18n::{CatalogKey, Message, MessageValue},
    message,
    wait_resources::WaitResourceKind,
};
use culprit_protocol::{
    ActivityWaitClass, DiagnosticLifecycle,
    activity::{ActivityFrameEvidence, ActivityLock, ActivityPoint, NativeSessionDetails, RequestPoint},
    blocking::Contended,
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::explanation::IncidentExplanation,
    diagnostic_scope::DiagnosticScope,
    own_focus::SeenByRead,
    recipes::Trigger,
};
use std::{borrow::Cow, convert::Infallible};

/// What a poll says of a request's wait. The rule of a signal looks at it. Whether an incident here can be about the
/// request, shared code decides before it asks, for a database and for a whole server alike.
#[derive(Clone, Copy, Debug)]
pub enum SeenWait {
    /// The engine knows the kind of the wait.
    Of(ActivityWaitClass),
    /// It names what the request waits for.
    For(WaitResourceKind),
}

/// One kind of signal, declared beside its rule like every other incident of an engine. How long it has lasted is not in
/// the wait, so the rule leaves the extent empty, and the polls measure it. A wait doesn't name a part either.
pub type SignalKind<Signal> = DeclaredIncident<SeenWait, SignalWords<Signal>, Infallible>;

/// What an engine says only about a signal.
pub struct SignalWords<Signal: 'static> {
    pub name: fn() -> SignalName,
    pub first_question: GeneralQuestion,
    /// See [`Trouble::shared_trouble`].
    pub in_common: fn(&Signal) -> Option<Cow<'_, str>>,
    /// See [`Trouble::contended`].
    pub waits_for: fn(&Signal) -> Option<Contended>,
    pub unanswered: Unanswered<Signal>,
}

/// What there is to say about a signal while no answer has explained it.
pub enum Unanswered<Signal: 'static> {
    /// See [`OwnWords::AroundTheWait`]. `waited` is the sentence that [`waited`] fills in.
    AroundTheWait { waited: fn(&Signal) -> CatalogKey<'static>, action: fn(&Signal) -> Message },
    /// It depends on the evidence of the case, so [`OwnSignal::unanswered`] says it.
    FromItsEvidence,
}

impl<Signal> Unanswered<Signal> {
    /// What there is to say about this signal, if its kind says it. `seen` is the request in a poll that can still be read.
    pub fn words<N, L, Source>(&self, signal: &Signal, seen: Option<SeenInPoll<'_, N, L, Source>>) -> Option<OwnWords> {
        let Self::AroundTheWait { waited, action } = self else { return None };
        let waited = seen.and_then(|seen| seen.waited(waited(signal)));
        Some(OwnWords::AroundTheWait { waited, action: action(signal) })
    }
}

/// A signal with the name and the declaration of its kind.
pub trait DeclaredSignal: Sized + 'static {
    fn kind(&self) -> (&'static str, &'static SignalKind<Self>);
}

impl<Signal: DeclaredSignal> Trouble for Signal {
    fn declared(&self) -> DeclaredTrouble {
        let (name, kind) = self.kind();
        DeclaredTrouble {
            of: kind.of,
            limit: kind.limit,
            responsible: kind.responsible,
            trigger: Trigger::Own((name, kind.asks)),
            over: kind.over.policy(),
        }
    }

    fn shared_trouble(&self) -> Option<Cow<'_, str>> {
        (self.kind().1.words.in_common)(self)
    }

    fn contended(&self) -> Option<Contended> {
        (self.kind().1.words.waits_for)(self)
    }
}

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
    /// The row in which a poll saw the request says enough to ask it. It asks for the statement of the request and for the
    /// work that it has done. All engines share this question.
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
    /// What it is about, if no poll shows that. A poll can only tell that its request is gone.
    fn seen_by_read(&self) -> Option<SeenByRead<'_>>;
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
