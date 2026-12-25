//! The signals that only one engine has.
//!
//! A signal opens a case and carries it on. The shared part of a case asks the signal and never which engine it is.

use crate::incident_limit::Trouble;
use culprit_model::{ActivityKey, i18n::Message};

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
    /// It is the trouble that this case is already about, although the request is described differently by now.
    fn continues(&self, ongoing: &Self) -> bool;
    fn name(&self) -> SignalName;
    fn general_question(&self) -> GeneralQuestion;
}
