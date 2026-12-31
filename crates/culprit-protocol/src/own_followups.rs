//! What an engine decides about its follow-up questions: when one is due, what justifies it and what its answer says.
//!
//! The host keeps the journal of the incidents, authenticates every capture and plans the reads. It never looks into a
//! proof or an answer itself, and an engine never builds the host's focus. [`RecordedProof`] and [`RecordedAnswer`] say
//! what follows from the saved value alone. [`OwnFollowups`] and [`OwnAnswers`] get the host's own types, which
//! [`FollowupHost`] names. An engine implements both for its facts, next to its knowledge and for every host. It asks for
//! what it needs from the host in its `where` clause: `Host::Fact: Lends<Self>` for its own fact in a record,
//! [`AnswersQuestion`] for the read behind a capture, [`AskedSessions`] for what it recorded about a read of sessions, and
//! [`ShowsSignal`] for its own signal in an incident and [`ShowsIncident`] for an incident that it found by itself.
//!
//! The unions of the proofs and of the answers come from the generated list. One question can belong to several engines.
//! Its shared owner implements the same traits.

use crate::{
    CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticOriginalRow, ExportedRecord,
    NativeReadContext, QueryHistoryDescription, QueryIdGeneration, ResponseRows, RetainedRecord,
    activity::{ActivityFocusSource, ActivityRequestFocus},
    invalid_page,
    own_datasets::OwnQuestions,
    own_rows::Lends,
    recipes::SharedTrigger,
    source_read::{FollowupOrigin, SnapshotReceipts, SourceReadExecutionScope},
};
use culprit_model::{
    ActivityKey, EngineId, EngineOwners, NativeIdentity, NativeQueryIdentity, Result, SourceState, i18n::Message,
};

/// The host's types that a follow-up is bound to.
pub trait FollowupHost: Sized + 'static {
    /// A request as a poll saw it.
    type Activity: 'static;
    type Capture: FollowupCapture<Self> + EngineOwners<EngineId> + 'static;
    type Record: FollowupRecord<Self> + RetainedRecord<Source = Self::Capture> + 'static;
    /// The union of the facts that only one engine has.
    type Fact: 'static;
    /// The union of the troubles that only one engine's records show.
    type Condition: 'static;
    /// The runs of a query that a history counted.
    type Runs: 'static;
    type Incident: FollowupIncident<Self>;
}

pub trait FollowupCapture<Host: FollowupHost>: ActivityFocusSource {
    /// Where and when it ran, whatever kind of rows it holds.
    fn read_context(&self) -> Result<NativeReadContext>;

    /// The trouble in one of its rows, if only one engine's records show it.
    fn own_condition(&self, record: &Host::Record) -> Option<Host::Condition>;

    /// The history of the queries that it read, if one of its rows can open an incident.
    fn incident_history(&self) -> Option<&QueryHistoryDescription>;

    /// The request that it asked about, if this is the one row in which the whole read found it. An error is only for a
    /// damaged capture.
    fn found_request(&self, record: &Host::Record) -> Result<Option<FoundRequest<'_, Host::Activity>>>;

    /// Whether its engine makes an answer out of these rows that is about this one. The caller has all rows of the read.
    fn answers_about(
        &self,
        observation: &DiagnosticEvidenceRef,
        rows: &[DiagnosticOriginalRow<'_, Host::Record>],
    ) -> bool;
}

/// A request that a later read found again, at work on the same statement.
pub struct FoundRequest<'a, Activity> {
    pub request: &'a ActivityRequestFocus<Activity>,
    /// When that read ended.
    pub read_until: &'a str,
}

/// A capture that can be the answer to one engine's questions.
pub trait AnswersQuestion<Question> {
    /// Where and when the question was answered, and how far that read got. `None` if the capture answers something else,
    /// or if it isn't about exactly one row.
    fn answered_read(&self, question: Question) -> Option<(&NativeReadContext, SourceState)>;

    /// Whether it was read for this question, however far the read got.
    fn was_asked(&self, question: Question) -> bool;
}

/// A capture that can be a read of sessions for one engine's question.
pub trait AskedSessions<Own> {
    /// What the engine recorded about that read. `None` for any other capture.
    fn asked_scope(&self) -> Option<&Own>;
}

pub trait FollowupRecord<Host: FollowupHost> {
    fn activity(&self) -> Option<&Host::Activity>;

    /// What only one engine knows, whether the record is an observation or a definition.
    fn own_fact(&self) -> Option<&Host::Fact>;

    fn runs(&self) -> Option<&Host::Runs>;
}

/// An incident that can be about a signal that only one engine has.
pub trait ShowsSignal<Signal> {
    fn own_signal(&self) -> Option<&Signal>;
}

/// An incident that an engine can find by itself, from what its server said at several times.
pub trait ShowsIncident<Own> {
    /// Once the incident has its evidence.
    fn own_incident(&self) -> Option<&Own>;
}

/// A capture with a row that shows by itself an incident which an engine finds.
pub trait RecordsIncident<Own, Record> {
    fn recorded_incident(&self, record: &Record) -> Option<Own>;
}

pub trait FollowupIncident<Host: FollowupHost> {
    /// The row that opened it.
    fn first(&self) -> &DiagnosticEvidenceRef;

    /// `None` as long as nobody can ask more about it, and for a trouble that only one engine has.
    fn cause(&self) -> Option<FollowupCause<'_>>;

    /// The trouble that only one engine's records show, once the incident has them.
    fn own_condition(&self) -> Option<&Host::Condition>;

    /// Whether nothing has answered its general question yet.
    fn is_unanswered(&self) -> bool;

    /// Whether the incident is about this request, at the place and time that it recorded.
    fn is_about(&self, request: &ActivityRequestFocus<Host::Activity>) -> bool;

    /// The request in a row of a poll. `None` if the row can't identify one.
    fn request_in(
        &self,
        source: &Host::Capture,
        row: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<ActivityRequestFocus<Host::Activity>>>;
}

/// The troubles that every engine can have, with what a further question about one can start from. An engine names each of
/// them, so a new one makes every engine decide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FollowupCause<'a> {
    /// A request waits for a lock.
    LockWait(&'a ActivityKey),
    /// The client of a request doesn't take the result. The statement is there if the poll knew it.
    ClientOutput { key: &'a ActivityKey, statement: Option<&'a NativeIdentity> },
    /// A request has run for long, and this row shows what it's at work on.
    CurrentWork(&'a DiagnosticEvidenceRef),
    /// A request has run for long, and nobody has seen yet what it's at work on. It can end before anybody looks.
    UnseenWork(&'a ActivityKey),
    /// A statement did far more in an hour than it usually does, or failed far more often. The engine says for each kind of
    /// such an hour in its `questions.rs` whether it asks. The ID means this query only in that history.
    StatementHour { trigger: SharedTrigger, query: &'a NativeQueryIdentity, query_ids: QueryIdGeneration },
}

/// What an engine still has to ask about a trouble that every engine can have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CauseQuestions<Question: 'static> {
    Asks(&'static [Question]),
    /// The engine knows nothing more that it could read about it.
    NoQuestion,
}

impl<Question: Copy + PartialEq> CauseQuestions<Question> {
    pub fn includes(self, question: Question) -> bool {
        matches!(self, Self::Asks(questions) if questions.contains(&question))
    }
}

/// Which row of its incident a question starts from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartsFrom {
    /// The one that opened the incident.
    First,
    /// The latest, because the question is about how things stand.
    Latest,
    /// A later row about the same request, once the same question had its first answer.
    Continuation,
}

/// What a proof says by itself.
pub trait RecordedProof<Host: FollowupHost> {
    /// Whether it's complete, and an original row like this one can be its basis.
    fn justifies(&self, basis: &DiagnosticEvidenceRef, target: &CollectionTarget) -> bool;

    fn starts_from(&self) -> StartsFrom;

    /// The request that it is about, if it kept one.
    fn request(&self) -> Option<&ActivityRequestFocus<Host::Activity>>;

    /// The request if it waits for its client to take the result. The host names such a wait with the profile of the
    /// admitted engine.
    fn output_wait(&self) -> Option<&ActivityRequestFocus<Host::Activity>>;

    /// Every row that it rests on, besides the original one.
    fn references(&self) -> Vec<&DiagnosticEvidenceRef>;

    /// The row of an earlier answer that nominated the question.
    fn observation(&self) -> Option<&DiagnosticEvidenceRef>;

    /// Whether the answer needs only some rows of its capture. [`OwnFollowups::keeps`] says which.
    fn selects_rows(&self) -> bool;

    /// What a report says about the reason for the question.
    fn history(&self) -> Vec<Message>;
}

/// What an answer says about the read that it comes from.
pub struct ReadResponse<'a> {
    pub context: &'a NativeReadContext,
    pub state: SourceState,
    /// When it saw at work what the asked request runs. The owner of the answer decides it.
    pub saw_work_at: Option<&'a str>,
}

/// What an answer says by itself.
pub trait RecordedAnswer<Host: FollowupHost> {
    fn is_valid(&self) -> bool;

    /// The original row of the incident, and where and when its capture ran.
    fn original(&self) -> (&DiagnosticEvidenceRef, &NativeReadContext);

    /// The capture that it was read from.
    fn result(&self) -> &DiagnosticCaptureRef;

    fn references(&self) -> Vec<&DiagnosticEvidenceRef>;

    fn response(&self) -> ReadResponse<'_>;

    /// Whether it says nothing because the request that it's about had ended before the read. If others still wait for
    /// the same, [`OwnAnswers::continues`] can then ask about the next one.
    fn came_too_late(&self) -> bool;

    /// What a report recommends next because of it.
    fn next_step(&self) -> Option<Message>;

    /// What a report says about it.
    fn history(&self) -> Vec<Message>;

    /// What a report says when the capture that it was read from can't be read anymore.
    fn without_capture(&self) -> Option<Message>;
}

impl<Host: FollowupHost, Answer: RecordedAnswer<Host>> RecordedAnswer<Host> for Box<Answer> {
    fn is_valid(&self) -> bool {
        self.as_ref().is_valid()
    }

    fn original(&self) -> (&DiagnosticEvidenceRef, &NativeReadContext) {
        self.as_ref().original()
    }

    fn result(&self) -> &DiagnosticCaptureRef {
        self.as_ref().result()
    }

    fn references(&self) -> Vec<&DiagnosticEvidenceRef> {
        self.as_ref().references()
    }

    fn response(&self) -> ReadResponse<'_> {
        self.as_ref().response()
    }

    fn came_too_late(&self) -> bool {
        self.as_ref().came_too_late()
    }

    fn next_step(&self) -> Option<Message> {
        self.as_ref().next_step()
    }

    fn history(&self) -> Vec<Message> {
        self.as_ref().history()
    }

    fn without_capture(&self) -> Option<Message> {
        self.as_ref().without_capture()
    }
}

/// The verified rows of an answer, with the receipts that a saved answer keeps.
pub struct VerifiedRead<'a, Host: FollowupHost> {
    pub receipts: SnapshotReceipts,
    pub rows: ResponseRows<'a, Host::Record>,
}

/// A read that has just answered a question, together with the original row that the question started from.
pub struct FreshRead<'a, Host: FollowupHost> {
    /// The capture of the original row.
    pub source: &'a Host::Capture,
    pub original: &'a Host::Record,
    pub read: VerifiedRead<'a, Host>,
}

/// Compares a saved answer with the same one from the rows that can still be read. If they differ, somebody changed one of
/// them, and neither counts.
pub fn says_the_same<Answer: PartialEq>(saved: &Answer, read_again: &Answer) -> Result<()> {
    (saved == read_again).then_some(()).ok_or_else(|| culprit_model::locate_error!(invalid_page()))
}

/// One row of an answer, as the kind of fact that its question asks for.
pub type AnswerFact<'a, Kind> = (&'a DiagnosticEvidenceRef, &'a Kind);

impl<'a, Host: FollowupHost> VerifiedRead<'a, Host> {
    /// The only row, or `None` if the read found nothing. A row of another kind refuses the answer.
    pub fn optional_fact<Own: 'a, Kind: 'a>(
        &self,
        select: impl Fn(&'a Own) -> Option<&'a Kind>,
    ) -> Result<Option<AnswerFact<'a, Kind>>>
    where
        Host::Fact: Lends<Own>,
    {
        self.rows.optional_record()?.map(|row| Self::fact(row, &select)).transpose()
    }

    /// The only row. An answer without one is refused, too.
    pub fn single_fact<Own: 'a, Kind: 'a>(
        &self,
        select: impl Fn(&'a Own) -> Option<&'a Kind>,
    ) -> Result<AnswerFact<'a, Kind>>
    where
        Host::Fact: Lends<Own>,
    {
        self.optional_fact(select)?.ok_or_else(|| culprit_model::locate_error!(invalid_page()))
    }

    /// Every row. One of another kind refuses the answer.
    pub fn facts<Own: 'a, Kind: 'a>(
        &self,
        select: impl Fn(&'a Own) -> Option<&'a Kind>,
    ) -> impl Iterator<Item = Result<AnswerFact<'a, Kind>>>
    where
        Host::Fact: Lends<Own>,
    {
        self.rows.verified().map(move |row| Self::fact(row?, &select))
    }

    /// The same for an answer that holds a limited number of rows.
    pub fn facts_up_to<Own: 'a, Kind: 'a>(
        &self,
        most: usize,
        select: impl Fn(&'a Own) -> Option<&'a Kind>,
    ) -> Result<Vec<AnswerFact<'a, Kind>>>
    where
        Host::Fact: Lends<Own>,
    {
        if self.rows.declared() as usize > most {
            return Err(culprit_model::locate_error!(invalid_page()));
        }
        self.facts(select).collect()
    }

    fn fact<Own: 'a, Kind: 'a>(
        row: DiagnosticOriginalRow<'a, Host::Record>,
        select: impl Fn(&'a Own) -> Option<&'a Kind>,
    ) -> Result<AnswerFact<'a, Kind>>
    where
        Host::Fact: Lends<Own>,
    {
        let fact = row.record.own_fact().and_then(|fact| fact.lend()).and_then(select);
        fact.map(|fact| (row.reference, fact)).ok_or_else(|| culprit_model::locate_error!(invalid_page()))
    }
}

/// A proof with the original row that it starts from. The host adds the question and checks the whole.
pub struct Nomination<Proof> {
    pub basis: DiagnosticEvidenceRef,
    pub target: CollectionTarget,
    pub proof: Proof,
}

impl<Proof> Nomination<Proof> {
    /// The question starts from the row in which a poll saw the request, and the proof keeps the request.
    pub fn of_request<Activity>(
        request: ActivityRequestFocus<Activity>,
        proof: impl FnOnce(Box<ActivityRequestFocus<Activity>>) -> Proof,
    ) -> Self {
        Self { basis: request.parent.clone(), target: request.target.clone(), proof: proof(Box::new(request)) }
    }

    pub fn map<Mapped>(self, map: impl FnOnce(Proof) -> Mapped) -> Nomination<Mapped> {
        Nomination { basis: self.basis, target: self.target, proof: map(self.proof) }
    }
}

/// How the questions of one owner come about, and whether what justified one still holds.
pub trait OwnFollowups<Host: FollowupHost>: OwnQuestions {
    type Proof: RecordedProof<Host>;

    /// What this engine can ask about a trouble that every engine can have. The host asks about it only what is named here.
    fn questions_about(cause: &FollowupCause<'_>) -> CauseQuestions<Self::Question>;

    /// The proof, if what the incident recorded is enough for one.
    fn nominate(question: Self::Question, incident: &Host::Incident) -> Option<Self::Proof>;

    /// Which recorded row could justify the question now.
    fn origin(question: Self::Question, incident: &Host::Incident) -> Option<FollowupOrigin<'_>>;

    /// The proof from the row that [`Self::origin`] named. `None` if the row doesn't justify the question. A row that
    /// continues an earlier answer goes to [`OwnAnswers::continues`] instead.
    fn from_input(
        question: Self::Question,
        origin: FollowupOrigin<'_>,
        incident: &Host::Incident,
        source: &Host::Capture,
        row: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>>;

    /// The proof from the request that the general question asked about and didn't find any more. All that is left of it is
    /// what the poll had seen, so an engine says here whether it can still find out more about work that has ended.
    fn from_asked(
        question: Self::Question,
        incident: &Host::Incident,
        asked: &ActivityRequestFocus<Host::Activity>,
    ) -> Result<Option<Nomination<Self::Proof>>>;

    /// Which of its questions the proof justifies.
    fn asked(proof: &Self::Proof) -> Self::Question;

    /// Whether this record is the original that the question starts from. `original` names its receipt and the target.
    fn matches_original(
        proof: &Self::Proof,
        original: (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &Host::Capture,
        record: &Host::Record,
    ) -> bool;

    /// Whether the rows of the earlier answer still say what nominated the question. The host has compared the original
    /// row first.
    fn matches_input(
        proof: &Self::Proof,
        original: (&DiagnosticEvidenceRef, &Host::Capture, &Host::Record),
        source: &Host::Capture,
        rows: &[DiagnosticOriginalRow<'_, Host::Record>],
    ) -> bool;

    /// Whether this row of an earlier answer nominated the question, and still says so. False if it takes more than the
    /// row to tell. [`Self::matches_input`] compares it with the original row as well.
    fn nominated_by(proof: &Self::Proof, source: &Host::Capture, row: &DiagnosticOriginalRow<'_, Host::Record>)
    -> bool;

    /// Whether the incident still calls for the question, and `basis` is the right row of it to start from. What the
    /// incident found out since then is [`OwnAnswers::follows`]'s to judge.
    fn fits_incident(proof: &Self::Proof, basis: &DiagnosticEvidenceRef, incident: &Host::Incident) -> bool;

    /// Whether the scope that the read recorded names the same request.
    fn matches_scope(proof: &Self::Proof, scope: &Host::Fact) -> bool;

    /// Whether the answer needs this record of its capture.
    fn keeps(proof: &Self::Proof, record: &Host::Record) -> bool;
}

/// How the questions of one owner get their answers, and what an earlier answer allows. The host hands an owner only its
/// own answers to the same incident, the oldest first.
pub trait OwnAnswers<Host: FollowupHost>: OwnFollowups<Host> {
    type Answer: RecordedAnswer<Host>;

    fn answer(question: Self::Question, proof: &Self::Proof, read: FreshRead<'_, Host>) -> Result<Self::Answer>;

    /// Which of its questions the answer belongs to.
    fn answered(answer: &Self::Answer) -> Self::Question;

    /// Whether the answer is about the request, the query or the transaction that the proof names.
    fn matches_participant(answer: &Self::Answer, proof: &Self::Proof) -> bool;

    /// Compares the answer with the rows that can still be read. `complete` says whether these are all of them.
    fn verify_reopened(
        answer: &Self::Answer,
        proof: &Self::Proof,
        read: VerifiedRead<'_, Host>,
        complete: bool,
    ) -> Result<()>;

    /// The proof for asking the same question again, from a later row of the incident: a second look at the same
    /// request, or the first one at the next request if the answer came too late. `None` if the row or the earlier answers
    /// don't call for it.
    fn continues(
        question: Self::Question,
        earlier: &[(&Self::Proof, &Self::Answer)],
        incident: &Host::Incident,
        source: &Host::Capture,
        row: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>>;

    /// Whether the earlier answers allow the question.
    fn follows(proof: &Self::Proof, earlier: &[(&Self::Proof, &Self::Answer)]) -> bool;

    /// Whether enough time has passed since the answer that it continues.
    fn is_due(proof: &Self::Proof, earlier: &[(&Self::Proof, &Self::Answer)], cooldown_seconds: u32) -> bool;

    /// The row of an earlier answer that already shows what the question would read. `None` if the question needs its own
    /// read. A host asks through [`earlier_input`], which offers only answers about the same original row.
    fn input_from<'a>(proof: &Self::Proof, earlier: &'a Self::Answer) -> Option<&'a DiagnosticEvidenceRef>;
}

/// The row of an earlier answer that spares the question with this proof its own read. Both start from the same original
/// row. The answer doesn't count if the server was started again or got another role in the meantime, because it's about
/// something else then. An answer isn't too old only because its incident is over.
pub fn earlier_input<'a, Host: FollowupHost, Own: OwnAnswers<Host>>(
    proof: &Own::Proof,
    basis: &DiagnosticEvidenceRef,
    earlier: &'a Own::Answer,
) -> Option<&'a DiagnosticEvidenceRef> {
    let (original, read_in) = earlier.original();
    let policy = Own::definition(Own::answered(earlier)).policy();
    let answered_in = SourceReadExecutionScope::under(policy, earlier.response().context);
    let is_same_server = answered_in.is_ok_and(|scope| scope.matches_original_context(read_in));
    (original == basis && is_same_server).then(|| Own::input_from(proof, earlier)).flatten()
}

/// Declares the answers of one engine, each with the question that it belongs to. The rest of [`RecordedAnswer`]
/// follows in braces.
#[macro_export]
macro_rules! own_answers {
    ($(#[$meta:meta])* $vis:vis enum $name:ident to $question:ident {
        $( $variant:ident($body:ty) => $identity:ident, )+
    } { $($rest:tt)* }) => {
        $(#[$meta])*
        $vis enum $name { $( $variant(Box<$body>), )+ }

        $( impl From<$body> for $name {
            fn from(answer: $body) -> Self {
                Self::$variant(Box::new(answer))
            }
        } )+

        impl $name {
            pub fn question(&self) -> $question {
                match self { $( Self::$variant(_) => $question::$identity, )+ }
            }
        }

        impl<Host: $crate::own_followups::FollowupHost> $crate::own_followups::RecordedAnswer<Host> for $name {
            fn is_valid(&self) -> bool {
                match self { $( Self::$variant(value) => value.is_valid(), )+ }
            }

            fn original(&self) -> (&$crate::DiagnosticEvidenceRef, &$crate::NativeReadContext) {
                match self { $( Self::$variant(value) => (&value.basis, &value.basis_context), )+ }
            }

            fn result(&self) -> &$crate::DiagnosticCaptureRef {
                match self { $( Self::$variant(value) => &value.result, )+ }
            }

            fn references(&self) -> Vec<&$crate::DiagnosticEvidenceRef> {
                match self { $( Self::$variant(value) => value.references().collect(), )+ }
            }

            fn response(&self) -> $crate::own_followups::ReadResponse<'_> {
                match self { $( Self::$variant(value) => $crate::own_followups::ReadResponse {
                    context: &value.result_context,
                    state: value.source_state,
                    saw_work_at: $crate::source_read::SeenWork::saw_work_at(value.as_ref()),
                }, )+ }
            }

            $($rest)*
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_saved_answer_counts_only_as_long_as_its_rows_say_the_same() {
        assert!(says_the_same(&"the import", &"the import").is_ok());
        let changed = says_the_same(&"the import", &"nobody").unwrap_err();
        assert_eq!(changed.code, invalid_page().code);
    }
}
