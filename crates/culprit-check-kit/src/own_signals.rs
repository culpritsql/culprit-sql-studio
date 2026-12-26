//! The signals that only one engine has.
//!
//! A signal opens a case and carries it on. The shared part of a case asks the signal and never which engine it is.

use crate::incident_limit::Trouble;
use culprit_model::{ActivityKey, i18n::Message};
use culprit_protocol::{diagnostic_scope::DiagnosticScope, own_focus::SeenByRead};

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

/// What an engine says about a signal of its own.
pub trait OwnSignal: Trouble {
    fn is_valid(&self) -> bool;
    /// The request that showed it.
    fn activity_key(&self) -> &ActivityKey;
    fn name(&self) -> SignalName;
    fn general_question(&self) -> GeneralQuestion;
    /// What it is about, if no poll shows that. It happened at one moment, so no poll can tell when it is over.
    fn seen_by_read(&self) -> Option<SeenByRead<'_>>;
    /// Whether an incident of this source can have it.
    fn fits_scope<Source>(&self, scope: &DiagnosticScope<Source>) -> bool;
}
