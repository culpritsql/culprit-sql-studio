//! What an investigation has to declare: who or what can be responsible for its trouble, which evidence shows it, and what
//! a reader is told as long as nobody is found. Every signal and every check answers this, and no answer is assumed.
use super::participants::{DerivedPartProof, DerivedStatementProof, ResponsiblePart};
use crate::DiagnosticEvidenceRef;
use culprit_model::{
    NativeIdentity, Result,
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    error_detail::DeliveryProblem,
    i18n::Message,
    locate_error,
};

#[derive(Clone, Copy, Debug)]
pub enum Responsibility {
    /// One of these, or several of them. `unknown` says what is missing as long as none is confirmed.
    OneOf { who: &'static [Suspect], unknown: fn() -> Message },
    /// What a finding is about is itself what has to change, such as an index or a setting. Its title names it.
    ItsSubject,
    /// Somebody is, and nothing that this incident reads says who. `missing` tells a reader what does.
    Unnamed { missing: fn() -> Message },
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

/// A job, a limit, a setting or the server's own work, as the server names it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PartName {
    name: String,
    identity: Option<NativeIdentity>,
    object: Option<String>,
    value: Option<String>,
    reached: Option<String>,
}

impl PartName {
    pub fn new(name: impl Into<String>) -> Self {
        Self { name: name.into(), ..Self::default() }
    }

    /// If its name alone doesn't say which one it is.
    pub fn identified(self, identity: NativeIdentity) -> Self {
        Self { identity: Some(identity), ..self }
    }

    /// The object that it works on, or that it is about.
    pub fn on(self, object: impl Into<String>) -> Self {
        Self { object: Some(object.into()), ..self }
    }

    /// What a setting or a limit was.
    pub fn at(self, value: impl Into<String>) -> Self {
        Self { value: Some(value.into()), ..self }
    }

    /// How much of a limit was in use.
    pub fn reached(self, used: impl Into<String>) -> Self {
        Self { reached: Some(used.into()), ..self }
    }

    pub fn responsible(
        self,
        kind: DerivedPartKind,
        proof: DerivedPartProof,
        evidence: Vec<DiagnosticEvidenceRef>,
    ) -> Result<ResponsiblePart> {
        let Self { name, identity, object, value, reached } = self;
        let mut part = ResponsiblePart::new(kind, name, proof, evidence)?;
        if let Some(identity) = identity {
            part = part.identified(identity)?;
        }
        if let Some(object) = object {
            part = part.on(object)?;
        }
        if let Some(value) = value {
            part = part.at(value)?;
        }
        if let Some(reached) = reached {
            part = part.reached(reached)?;
        }
        Ok(part)
    }
}

/// What a row names as responsible besides statements and sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedPart {
    pub kind: DerivedPartKind,
    pub shown_by: PartEvidence,
    pub name: PartName,
}

impl NamedPart {
    pub fn suspect(&self) -> Suspect {
        Suspect::Part(self.kind, self.shown_by)
    }

    /// `row` is the one that names it. Whoever worked for a job or for maintenance is a session, so a row alone can't say
    /// that.
    pub fn shown_in(self, row: DiagnosticEvidenceRef) -> Result<ResponsiblePart> {
        let proof = match self.shown_by {
            PartEvidence::EngineReported => DerivedPartProof::EngineReported,
            PartEvidence::ReachedLimit => DerivedPartProof::ReachedLimit,
            PartEvidence::FoundByCheck => DerivedPartProof::FoundByCheck,
            PartEvidence::RanAsParticipant => return Err(locate_error!(DeliveryProblem::InvalidContract.error())),
        };
        self.name.responsible(self.kind, proof, vec![row])
    }
}

impl DerivedStatementProof {
    pub fn kind(&self) -> StatementEvidence {
        match self {
            Self::MeasuredWork => StatementEvidence::MeasuredWork,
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
            Self::Unnamed { .. } | Self::Nobody { .. } => false,
        }
    }

    /// The jobs, limits, settings and maintenance that were declared. Each needs somebody who can name it.
    pub fn parts(&self) -> impl Iterator<Item = Suspect> + use<> {
        let who: &'static [Suspect] = match *self {
            Self::OneOf { who, .. } => who,
            Self::ItsSubject | Self::Unnamed { .. } | Self::Nobody { .. } => &[],
        };
        who.iter().copied().filter(|suspect| matches!(suspect, Suspect::Part(..)))
    }
}
