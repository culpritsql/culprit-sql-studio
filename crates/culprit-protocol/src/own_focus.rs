//! The follow-up questions that only one engine can ask about a request of a poll. The engine's own question type answers
//! for them, so that the host can plan, admit and save each without knowing what it is about.

use crate::{
    CollectionSubject, DatasetFields, DiagnosticCaptureRef, DiagnosticEvidenceRef, NativeReadContext, SourcePartition,
    activity::{
        ActivityFocusSource, ActivityFrameEvidence, ActivityRequestFocus, AskedChain, ChainRead, SnapshotSelectionFocus,
    },
    collection_selection::CollectionSelection,
    collector_fleet::MissingIdentity,
    diagnostic_revision::{FocusPlan, FocusResult, NativeAnswer},
    diagnostic_scope::DiagnosticScope,
    invalid_page,
    own_rows::{HostSource, Lends},
};
use culprit_model::{ActivityKey, Counter, Result, StateSourceCoverage, i18n::Message, locate_error};

/// What a question of this engine found, as the engine reports it.
pub trait OwnAnswer: NativeAnswer {
    type Signal;

    /// Whether it is the answer to what this signal asks.
    fn answers(&self, signal: &Self::Signal) -> bool;
    /// The row that a further question of this engine starts from. `None` if the answer calls for no other.
    fn leads_on_from(&self) -> Option<&DiagnosticEvidenceRef>;
    /// The incident had the earlier answer until now. This one keeps from it what its own read can't know.
    fn following(self, earlier: &Self) -> Self;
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
    /// Whether a poll saw a lock wait that warrants following the chain.
    fn is_lock_wait(&self) -> bool;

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
    /// Complete the question with the participants that the poll identified. Return `None` if
    /// the question cannot add evidence for any of them, including the original request.
    fn with_participants(self, others: AskedChain) -> Option<Self>;
    /// What the login needs before the source answers.
    fn missing_right(&self) -> Option<Message>;
    /// The words for what [`QuestionRead::found`] counted.
    fn finding(&self, found: Option<u32>) -> Option<Message>;

    /// The engine's own questions that the incident still has, in the order in which they are asked. A question that
    /// every engine can ask isn't among them.
    fn next(incident: &impl AskingIncident<Self::Request, Self::Signal, Self::Answer>) -> Vec<Self::Recipe>;
    /// The question about a request that a poll saw. `request` is what the host could make out of the row, and `seen` the
    /// row itself. `poll` is there if the question needs every request of the poll, as its recipe says.
    fn about_request<Source: ActivityFocusSource>(
        incident: &impl AskingIncident<Self::Request, Self::Signal, Self::Answer>,
        request: std::result::Result<ActivityRequestFocus<Self::Request>, MissingIdentity>,
        seen: &Self::Request,
        poll: Option<&ActivityFrameEvidence<'_, Self::Request, Source>>,
    ) -> Result<FocusPlan<Self>>;
    /// Whether its read looks at this request, too. An answer without the trouble of another one says nothing.
    fn asks_about(&self, request: &ActivityKey) -> bool;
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
    /// Whether such a read can find incidents of its own, and not only answer one that asked. The collector keeps its rows
    /// as evidence, also if no poll called for it.
    fn finds_incidents(scope: &Fact) -> bool;

    /// How often the answer has what the incident asked for. `None` if the question's own report says it, or if the read
    /// can't tell.
    fn found(&self, sources: &[StateSourceCoverage], rows: &[&Fact]) -> Result<Option<u32>>;
}

/// The read that answered a question. The host has compared every row with its receipt, and has all that the capture
/// declares, in the order in which they were read.
pub struct AnswerRead<'a, Source: HostSource, Request> {
    pub source: &'a Source,
    pub capture: &'a DiagnosticCaptureRef,
    pub rows: Vec<(&'a DiagnosticEvidenceRef, &'a Source::Row)>,
    /// The poll that the question was made from, if [`BuildsOn::built_from`] of the scope names it.
    pub poll: Option<&'a ActivityFrameEvidence<'a, Request, Source>>,
}

impl<'a, Source: HostSource, Request> AnswerRead<'a, Source, Request> {
    /// For a question that one row can answer. An error if there are more.
    pub fn only_row(&self) -> Result<Option<(&'a DiagnosticEvidenceRef, &'a Source::Row)>> {
        match self.rows.as_slice() {
            [] => Ok(None),
            [row] => Ok(Some(*row)),
            _ => Err(locate_error!(invalid_page())),
        }
    }
}

/// What such a read says. It is the same for every incident that asked.
pub struct AnswerOf<'a, Request, Answer> {
    pub found: FocusResult<Answer>,
    /// The statements that the read brought along of those whom the question named. The host shows them in the incidents
    /// that come next too.
    pub texts: Option<ChainRead<'a, Request>>,
}

/// How an engine reads the answers to its questions.
pub trait ReadsAnswer<Source: HostSource, Fact>: FocusedQuestion {
    /// An error is only for a damaged capture, or for one that answers no question of this engine.
    fn read<'a>(
        scope: &'a Fact,
        read: &AnswerRead<'a, Source, Self::Request>,
    ) -> Result<AnswerOf<'a, Self::Request, Self::Answer>>;

    /// Whether this read has every row that a saved answer names, each in the role that the answer gives it. Nobody asks
    /// what the engine would say about them today: a newer version can judge the same rows differently, and the saved
    /// answer stays as true as it was.
    fn has_rows_of(scope: &Fact, read: &AnswerRead<'_, Source, Self::Request>, saved: &Self::Answer) -> bool;

    /// Whether a saved answer can be about this row of a read, as far as the row alone shows it. A report can have this row
    /// without the others that the answer names, so `true` says nothing about those. Only [`Self::has_rows_of`], with the
    /// whole capture, says that the answer has its rows.
    fn is_about(row: &LaterRow<'_, Source, Fact>, saved: &Self::Answer) -> bool;

    /// The question that a row of a later read calls for. `None` if nobody has to ask anything more about it. The host
    /// asks this to say how the question stands, before it loads the poll to plan it.
    fn called_for_by(row: &LaterRow<'_, Source, Fact>) -> Option<Self::Recipe>;
}

/// What the host loads to check something that an engine made out of earlier captures.
pub struct BuiltFrom<'a> {
    /// The poll with all of its rows.
    pub poll: DiagnosticCaptureRef,
    /// How to check the selection against the original observations.
    pub selection: SelectionBasis<'a>,
}

/// Only a later observation needs a second capture. The host can reconstruct a
/// wait directly from the poll, even if all the participants have since left.
#[derive(Clone, Copy)]
pub enum SelectionBasis<'a> {
    Poll,
    LaterRow(&'a DiagnosticEvidenceRef),
    LockWait { waiter: &'a DiagnosticEvidenceRef, participants: &'a AskedChain },
}

impl<'a> SelectionBasis<'a> {
    pub fn later_row(self) -> Option<&'a DiagnosticEvidenceRef> {
        match self {
            Self::LaterRow(row) => Some(row),
            Self::Poll | Self::LockWait { .. } => None,
        }
    }
}

/// A question or a signal of an engine, or a fact that names what a read of it was for.
pub trait BuildsOn {
    /// `None` if it names no earlier capture, or only one row of a poll. The host checks such a row itself.
    fn built_from(&self) -> Option<BuiltFrom<'_>>;
}

/// A row of a later read, with what the engine asked for in that read.
pub struct LaterRow<'a, Source, Fact> {
    pub source: &'a Source,
    pub scope: &'a Fact,
    pub reference: &'a DiagnosticEvidenceRef,
    pub fact: &'a Fact,
}

impl<'a, Source, Fact> LaterRow<'a, Source, Fact> {
    /// `None` if another engine read it.
    pub fn of<Own: 'a>(&self) -> Option<LaterRow<'a, Source, Own>>
    where
        Fact: Lends<Own>,
    {
        let (scope, fact) = (self.scope.lend()?, self.fact.lend()?);
        Some(LaterRow { source: self.source, scope, reference: self.reference, fact })
    }
}

/// The engine's check of its own question, signal or fact against the captures that it was made from. Each capture is
/// checked by itself, because a report can have only one of them. One that fits proves nothing yet: only the host says
/// that something is proven, after it has every capture that [`BuildsOn::built_from`] names and has made sure that they
/// belong together.
pub trait Provable<Source, Request, Fact>: BuildsOn {
    /// Whether the poll shows what it says about it. An error is only for damaged data: whoever gets one can't tell that
    /// the question itself was wrong, and an answer gets lost behind it.
    fn is_shown_by_poll(&self, poll: &ActivityFrameEvidence<'_, Request, Source>) -> Result<bool>;
    /// Whether the row of the later read does. `false` for whatever goes back to a poll alone.
    fn is_shown_by_row(&self, row: &LaterRow<'_, Source, Fact>) -> bool;
}

/// Let the engine check it against a poll of a host that has the engine's facts among its own.
pub fn is_shown_by_poll_of<Source, Request, Fact: Lends<Own>, Own>(
    built: &impl Provable<Source, Request, Own>,
    poll: &ActivityFrameEvidence<'_, Request, Source>,
) -> Result<bool> {
    built.is_shown_by_poll(poll)
}

/// Let the engine check it against a row of the host. A row of another engine shows nothing of it.
pub fn is_shown_by_own_row<Source, Request, Fact: Lends<Own>, Own>(
    built: &impl Provable<Source, Request, Own>,
    row: &LaterRow<'_, Source, Fact>,
) -> bool {
    row.of().is_some_and(|own| built.is_shown_by_row(&own))
}

/// What an engine makes out of a row of a later read: a further question, or an incident of its own.
pub trait FromLaterRow<Source, Request, Fact>: Provable<Source, Request, Fact> + Sized {
    /// `poll` is the one that the read was for. Captures that contradict each other are an error.
    fn from_later_row(
        row: &LaterRow<'_, Source, Fact>,
        poll: &ActivityFrameEvidence<'_, Request, Source>,
    ) -> Result<FocusPlan<Self>>;
}

/// `None` if another engine read the row.
pub fn from_own_row<Source, Request, Fact: Lends<Own>, Own, Made: FromLaterRow<Source, Request, Own>>(
    row: &LaterRow<'_, Source, Fact>,
    poll: &ActivityFrameEvidence<'_, Request, Source>,
) -> Result<Option<FocusPlan<Made>>> {
    row.of().map(|own| Made::from_later_row(&own, poll)).transpose()
}

/// A wait that no poll shows. A later read found it for a request that a poll had seen.
pub struct SeenByRead<'a> {
    /// The request in its poll.
    pub request: &'a DiagnosticEvidenceRef,
    /// The row of the later read.
    pub row: &'a DiagnosticEvidenceRef,
    pub key: &'a ActivityKey,
    pub waited: Option<Counter>,
    pub observed_at: &'a str,
}

/// Reopened capture rows and optional parent activity frame for explaining an engine's focused diagnosis.
pub struct DiagnosisRead<'a, Source: HostSource, Request> {
    pub source: &'a Source,
    pub rows: Vec<(DiagnosticEvidenceRef, &'a Source::Row)>,
    pub position: usize,
    pub read_complete: bool,
    pub poll: Option<&'a ActivityFrameEvidence<'a, Request, Source>>,
    pub owner: culprit_model::Engine,
    pub roster: &'a culprit_model::Roster,
}

impl<'a, Source: HostSource, Request> DiagnosisRead<'a, Source, Request> {
    pub fn selected(&self) -> Result<&'a Source::Row> {
        self.rows.get(self.position).map(|(_, row)| *row).ok_or_else(|| locate_error!(invalid_page()))
    }

    pub fn observations_for<'b>(&'b self, source_id: &'b str) -> impl Iterator<Item = &'a Source::Row> + 'b {
        use crate::own_rows::StoredRow as _;
        self.rows.iter().map(|(_, row)| *row).filter(move |row| row.sample().is_from(source_id))
    }

    pub fn sole_outcome(&self) -> Result<culprit_model::SourceOutcome> {
        let header = self.source.operational_header().ok_or_else(|| locate_error!(invalid_page()))?;
        let [coverage] = header.sources.as_slice() else {
            return Err(locate_error!(invalid_page()));
        };
        culprit_model::coverage::read_outcome(coverage, self.rows.len(), self.read_complete)
    }
}

/// How an engine's focused diagnosis explains itself from the reopened capture and optional parent poll.
pub trait ExplainsDiagnosis<Source: HostSource, Request>: OwnAnswer {
    fn needs_poll(&self) -> bool;
    fn explain(
        &self,
        read: &DiagnosisRead<'_, Source, Request>,
    ) -> Result<crate::derived_diagnosis::explanation::IncidentExplanation>;
}
