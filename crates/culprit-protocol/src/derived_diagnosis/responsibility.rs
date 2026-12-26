//! What an investigation has to declare: who or what can be responsible for its trouble, which evidence shows it, and what
//! a reader is told as long as nobody is found. Every signal and every check answers this, and no answer is assumed.
use super::participants::{DerivedPartProof, DerivedStatementProof};
use culprit_model::{
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    i18n::Message,
};

#[derive(Clone, Copy, Debug)]
pub enum Responsibility {
    /// One of these, or several of them. `unknown` says what is missing as long as none is confirmed.
    OneOf { who: &'static [Suspect], unknown: fn() -> Message },
    /// What a finding is about is itself what has to change, such as an index or a setting. Its title names it.
    ItsSubject,
    /// There is nobody to look for.
    Nobody { reason: fn() -> Message },
}

/// Who or what can be responsible, and what shows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Suspect {
    Statement(StatementEvidence),
    /// A session in this role, even if nobody knows what it ran.
    Session(Role),
    Part(DerivedPartKind, PartEvidence),
}

/// The kinds of [`DerivedStatementProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementEvidence {
    MeasuredWork,
    QueuedRequest,
    RunningTask,
    StatementReservation,
    StatementTransaction,
}

/// The kinds of [`DerivedPartProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartEvidence {
    EngineReported,
    ReachedLimit,
    FoundByCheck,
    RanAsParticipant,
}

impl DerivedStatementProof {
    pub fn kind(&self) -> StatementEvidence {
        match self {
            Self::MeasuredWork => StatementEvidence::MeasuredWork,
            Self::QueuedRequest => StatementEvidence::QueuedRequest,
            Self::RunningTask => StatementEvidence::RunningTask,
            Self::StatementReservation => StatementEvidence::StatementReservation,
            Self::StatementTransaction { .. } => StatementEvidence::StatementTransaction,
        }
    }
}

impl DerivedPartProof {
    pub fn kind(&self) -> PartEvidence {
        match self {
            Self::EngineReported => PartEvidence::EngineReported,
            Self::ReachedLimit => PartEvidence::ReachedLimit,
            Self::FoundByCheck => PartEvidence::FoundByCheck,
            Self::RanAsParticipant { .. } => PartEvidence::RanAsParticipant,
        }
    }
}

impl Responsibility {
    /// Whether somebody of this kind was declared. What nobody declared may be shown, and it is never confirmed.
    pub fn expects(&self, suspect: Suspect) -> bool {
        match self {
            Self::OneOf { who, .. } => who.contains(&suspect),
            Self::ItsSubject => {
                matches!(suspect, Suspect::Part(_, PartEvidence::FoundByCheck))
            }
            Self::Nobody { .. } => false,
        }
    }
}
