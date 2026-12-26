//! What an engine decides about its follow-up questions: when one is due, what justifies it and what its answer says.
//!
//! The host keeps the journal of the incidents, authenticates every capture and plans the reads. It never looks into a
//! proof or an answer itself, and an engine never builds the host's focus. [`RecordedProof`] and [`RecordedAnswer`] say
//! what follows from the saved value alone. The other traits get the host's own types, which [`FollowupHost`] names. An
//! engine that needs no more from them than the traits here say is implemented next to its knowledge, for every host.
//! The unions of the proofs and of the answers come from the generated list. One question can belong to several engines.
//! Its shared owner implements the same traits.

use crate::{
    CollectionTarget, DiagnosticCaptureRef, DiagnosticEvidenceRef, DiagnosticOriginalRow, ExportedRecord,
    NativeReadContext,
    activity::{ActivityFocusSource, ActivityRequestFocus},
    own_datasets::OwnQuestions,
    source_read::FollowupOrigin,
};
use culprit_model::{ActivityKey, Result, SourceState, i18n::Message};

/// The host's types that a follow-up is bound to.
pub trait FollowupHost: Sized + 'static {
    /// A request as a poll saw it.
    type Activity;
    type Capture: FollowupCapture;
    type Record: FollowupRecord<Self::Activity>;
    /// The union of the facts that only one engine has.
    type Fact;
    type Incident: FollowupIncident<Self>;
    /// The questions that an incident has already asked.
    type Stages;
    /// The authenticated original row together with the rows of the answer.
    type Originals<'a>;
    type Response<'a>;
}

pub trait FollowupCapture: ActivityFocusSource {
    /// Where and when a poll of the activity ran.
    fn activity_read_context(&self) -> Result<NativeReadContext>;
}

pub trait FollowupRecord<Activity> {
    fn activity(&self) -> Option<&Activity>;
}

pub trait FollowupIncident<Host: FollowupHost> {
    /// The row that opened it.
    fn first(&self) -> &DiagnosticEvidenceRef;

    /// The request that waits for a lock, if the incident is about one.
    fn lock_wait(&self) -> Option<&ActivityKey>;

    /// Whether the incident is about this request, at the place and time that it recorded.
    fn is_about(&self, request: &ActivityRequestFocus<Host::Activity>) -> bool;

    /// The request in a row of a poll. `None` if the row can't identify one.
    fn request_in(
        &self,
        source: &Host::Capture,
        row: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<ActivityRequestFocus<Host::Activity>>>;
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

    /// Whether the answer needs only some rows of its capture. [`OwnProof::keeps`] says which.
    fn selects_rows(&self) -> bool;

    /// What a report says about the reason for the question.
    fn history(&self) -> Vec<Message>;
}

/// How a proof, which was recorded before anybody asked, fits the host's captures and incidents.
pub trait OwnProof<Host: FollowupHost>: RecordedProof<Host> {
    /// Where and when the capture of the original row ran.
    fn original_context(&self, original: &Host::Capture) -> Result<NativeReadContext>;

    /// Whether this record is the original that the question starts from. `original` names its receipt and the target.
    fn matches_original(
        &self,
        original: (&DiagnosticEvidenceRef, &CollectionTarget),
        source: &Host::Capture,
        record: &Host::Record,
    ) -> bool;

    /// Whether the rows of the earlier answer still say what nominated the question. The host has compared the original
    /// row first.
    fn matches_input(
        &self,
        original: (&DiagnosticEvidenceRef, &Host::Capture, &Host::Record),
        source: &Host::Capture,
        rows: &[DiagnosticOriginalRow<'_, Host::Record>],
    ) -> bool;

    /// Whether the incident still calls for the question, and `basis` is the right row of it to start from.
    fn fits_incident(&self, basis: &DiagnosticEvidenceRef, incident: &Host::Incident) -> bool;

    /// Whether the earlier questions of the incident allow this one.
    fn follows(&self, stages: &Host::Stages) -> bool;

    /// Whether enough time has passed since the answer that it continues.
    fn is_due(&self, incident: &Host::Incident, cooldown_seconds: u32) -> bool;

    /// Whether the scope that the read recorded names the same request.
    fn matches_scope(&self, scope: &Host::Fact) -> bool;

    fn keeps(&self, record: &Host::Record) -> bool;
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

    /// What a report recommends next because of it.
    fn next_step(&self) -> Option<Message>;

    /// What a report says about it.
    fn history(&self) -> Vec<Message>;
}

/// How an answer fits the question and the rows that can still be read.
pub trait OwnAnswer<Host: FollowupHost>: RecordedAnswer<Host> {
    type Proof;

    /// Whether it is about the request, the query or the transaction that the proof names.
    fn matches_participant(&self, proof: &Self::Proof) -> bool;

    /// Compares it with the rows that can still be read. `complete` says whether these are all of them.
    fn verify_reopened(&self, proof: &Self::Proof, response: Host::Response<'_>, complete: bool) -> Result<()>;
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

    fn next_step(&self) -> Option<Message> {
        self.as_ref().next_step()
    }

    fn history(&self) -> Vec<Message> {
        self.as_ref().history()
    }
}

impl<Host: FollowupHost, Answer: OwnAnswer<Host>> OwnAnswer<Host> for Box<Answer> {
    type Proof = Answer::Proof;

    fn matches_participant(&self, proof: &Self::Proof) -> bool {
        self.as_ref().matches_participant(proof)
    }

    fn verify_reopened(&self, proof: &Self::Proof, response: Host::Response<'_>, complete: bool) -> Result<()> {
        self.as_ref().verify_reopened(proof, response, complete)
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

/// How the questions of one owner come about.
pub trait OwnFollowups<Host: FollowupHost>: OwnQuestions {
    type Proof: OwnProof<Host>;

    /// The question that the signal of an incident calls for, before anybody has enrolled it.
    fn awaited(incident: &Host::Incident) -> Option<Self::Question>;

    /// The proof, if what the incident recorded is enough for one.
    fn nominate(question: Self::Question, incident: &Host::Incident) -> Option<Self::Proof>;

    /// Which recorded row could justify the question now.
    fn origin(question: Self::Question, incident: &Host::Incident) -> Option<FollowupOrigin<'_>>;

    /// The proof from the row that [`Self::origin`] named. `None` if the row doesn't justify the question.
    fn from_input(
        question: Self::Question,
        origin: FollowupOrigin<'_>,
        incident: &Host::Incident,
        source: &Host::Capture,
        row: (&DiagnosticEvidenceRef, &ExportedRecord<Host::Record>),
    ) -> Result<Option<Nomination<Self::Proof>>>;

    /// Which of its questions the proof justifies.
    fn asked(proof: &Self::Proof) -> Self::Question;
}

/// How the questions of one owner get their answers.
pub trait OwnAnswers<Host: FollowupHost>: OwnFollowups<Host> {
    type Answer: OwnAnswer<Host, Proof = Self::Proof>;

    fn answer(question: Self::Question, proof: &Self::Proof, originals: Host::Originals<'_>) -> Result<Self::Answer>;

    /// Which of its questions the answer belongs to.
    fn answered(answer: &Self::Answer) -> Self::Question;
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
