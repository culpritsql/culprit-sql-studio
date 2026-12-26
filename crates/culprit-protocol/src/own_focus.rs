//! The follow-up questions that only one engine can ask about a request of a poll. The engine's own question type answers
//! for them, so that the host can plan, admit and save each without knowing what it is about.

use crate::{
    CollectionSubject, DatasetFields, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
    activity::{ActivityRequestFocus, AskedChain, SnapshotSelectionFocus},
    collection_selection::CollectionSelection,
    diagnostic_revision::NativeAnswer,
    diagnostic_scope::DiagnosticScope,
};
use culprit_model::{Result, StateSourceCoverage, i18n::Message};

/// What a question of this engine found, as the engine reports it.
pub trait OwnAnswer: NativeAnswer {
    type Signal;

    /// Whether it is the answer to what this signal asks.
    fn answers(&self, signal: &Self::Signal) -> bool;
    /// The row that a further question of this engine starts from. `None` if the answer calls for no other.
    fn leads_on_from(&self) -> Option<&DiagnosticEvidenceRef>;
}

/// The incident that a question belongs to, as its engine sees it.
pub trait AskingIncident<Request, Signal, Answer> {
    type Source;

    fn scope(&self) -> &DiagnosticScope<Self::Source>;
    /// The row that opened it.
    fn opened_by(&self) -> &DiagnosticEvidenceRef;
    /// The engine's own signal. `None` for one that every engine can have.
    fn own_signal(&self) -> Option<&Signal>;
    /// What an earlier question of this engine found.
    fn own_answer(&self) -> Option<&Answer>;
    /// Whether it is about a request that has run for long.
    fn is_slow_request(&self) -> bool;
    /// Whether one of its polls saw this request.
    fn has_seen(&self, request: &ActivityRequestFocus<Request>) -> bool;
    /// Whether it is about this very request, and not only about something that others wait for too.
    fn is_about(&self, request: &ActivityRequestFocus<Request>) -> bool;
}

pub trait FocusedQuestion: Sized {
    type Request;
    type Dataset;
    type Recipe;
    type Signal;
    type Answer: OwnAnswer<Signal = Self::Signal>;

    fn recipe(&self) -> Self::Recipe;
    fn is_valid(&self) -> bool;
    /// The request that the question starts from.
    fn participant(&self) -> &ActivityRequestFocus<Self::Request>;
    fn participant_mut(&mut self) -> &mut ActivityRequestFocus<Self::Request>;
    /// The read whose every request the question covers. `None` if it is about its participant alone.
    fn whole_poll(&self) -> Option<&NativeReadContext>;
    /// The rows that it builds on.
    fn references(&self) -> Vec<&DiagnosticEvidenceRef>;
    /// Name the others whose statements the answer shall show. A question without room for them stays as it is.
    fn ask_about(&mut self, others: AskedChain);
    /// What the login needs before the source answers.
    fn missing_right(&self) -> Option<Message>;
    /// The words for what [`QuestionRead::found`] counted.
    fn finding(&self, found: Option<u32>) -> Option<Message>;

    /// Whether this incident may ask it. The host checks the incident itself.
    fn is_asked_by(&self, incident: &impl AskingIncident<Self::Request, Self::Signal, Self::Answer>) -> bool;

    /// The question that a request asks of this dataset.
    fn of_request(
        dataset: Self::Dataset,
        focus: &SnapshotSelectionFocus<Self::Request>,
        partition: Option<&SourcePartition>,
    ) -> Option<Self>;
    /// Its recipe alone.
    fn recipe_of_request(
        dataset: Self::Dataset,
        focus: &SnapshotSelectionFocus<Self::Request>,
        partition: Option<&SourcePartition>,
    ) -> Option<Self::Recipe>;
    /// Whether such a request may be about this subject.
    fn admit_request(
        dataset: Self::Dataset,
        focus: &SnapshotSelectionFocus<Self::Request>,
        partition: Option<&SourcePartition>,
        subject: &CollectionSubject,
    ) -> Result<()>;
}

/// How the engine's facts carry its questions and their answers.
pub trait QuestionRead<Fact>: FocusedQuestion {
    /// The read that asks the question, on the shared resource if a partition is given. `None` if it can't run there.
    fn selection<D, Target, Focus, Execution>(
        &self,
        partition: Option<&SourcePartition>,
        target: impl Fn(Fact) -> Target,
    ) -> Option<CollectionSelection<D, Self::Request, Target, Focus, Execution>>
    where
        D: From<Self::Dataset>;

    /// The question of a selected target.
    fn of_target(target: &Fact, dataset: DatasetFields<Self::Dataset>) -> Option<Self>;
    /// The question that a capture answered, as its scope says.
    fn of_answer(scope: &Fact) -> Option<Self>;

    /// How often the answer has what the incident asked for. `None` if the question's own report says it, or if the read
    /// can't tell.
    fn found(&self, sources: &[StateSourceCoverage], rows: &[&Fact]) -> Result<Option<u32>>;
}
