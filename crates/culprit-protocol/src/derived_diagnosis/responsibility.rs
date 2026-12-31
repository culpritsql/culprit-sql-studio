//! What an investigation has to declare: who or what can be responsible for its trouble, which evidence shows it, and what
//! a reader is told as long as nobody is found. Every signal and every check answers this, and no answer is assumed.
use super::participants::{DerivedActor, DerivedPartProof, DerivedStatementProof, ResponsiblePart};
use crate::DiagnosticEvidenceRef;
use culprit_model::{
    Counter, NativeIdentity, ObservationBounds, Result,
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role, DerivedSessionState},
    error_detail::DeliveryProblem,
    i18n::Message,
    locate_error,
    plan::ActivityClient,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Clone, Copy, Debug)]
pub enum Responsibility {
    /// One of these, or several of them. `unknown` says what is missing as long as none is confirmed.
    OneOf { who: &'static [Suspect], unknown: fn() -> Message },
    /// Many need the same thing, and it can be measured who needed the most of it. That shows who had a part in the
    /// trouble, and never that one of them is the reason. `open` says so, whether somebody is named or not.
    Contributors { open: fn() -> Message },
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
    AskedForIt,
}

/// The kinds of [`DerivedPartProof`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartEvidence {
    EngineReported,
    ReachedLimit,
    FoundByCheck,
    Listed,
    Likely,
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
    listed: Option<Box<Listed>>,
}

/// The row of a list that shows it, which can be another one than the row that opened the case.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Listed {
    at: String,
    row: DiagnosticEvidenceRef,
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

    /// The row of a list that shows it, and when the server made that list.
    pub fn listed(self, at: impl Into<String>, row: DiagnosticEvidenceRef) -> Self {
        Self { listed: Some(Box::new(Listed { at: at.into(), row })), ..self }
    }

    pub fn responsible(
        self,
        kind: DerivedPartKind,
        proof: DerivedPartProof,
        evidence: Vec<DiagnosticEvidenceRef>,
    ) -> Result<ResponsiblePart> {
        let Self { name, identity, object, value, reached, listed: _ } = self;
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

/// Whom or what a row names as responsible.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Named {
    Part(NamedPart),
    Session(Box<NamedSession>),
    /// The statement that the incident is about.
    Statement(StatementPart),
}

/// What the counters of a statement say about why it had its trouble.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StatementPart {
    DidTheWork,
    /// Its runs waited for locks in this time. The polls show who had them.
    WaitedForLocks(ObservationBounds),
}

impl Named {
    /// Everybody whom it names. A statement stands with its session.
    pub fn suspects(&self) -> Vec<Suspect> {
        match self {
            Self::Part(part) => vec![Suspect::Part(part.kind, part.shown_by)],
            Self::Statement(StatementPart::DidTheWork) => vec![Suspect::Statement(StatementEvidence::MeasuredWork)],
            // It was only held up.
            Self::Statement(StatementPart::WaitedForLocks(_)) => vec![],
            Self::Session(named) => {
                let ran = named.session.statement.as_ref().map(|statement| statement.ran);
                let is_whole = ran == Some(WhenItRan::WholeTransaction);
                let statement = is_whole.then_some(Suspect::Statement(StatementEvidence::StatementTransaction));
                std::iter::once(Suspect::Session(named.role)).chain(statement).collect()
            }
        }
    }
}

/// A session, and the part that it had.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedSession {
    pub role: Role,
    pub session: SeenSession,
}

/// What the row of an incident says about a session, or about a transaction that has none any more.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct SeenSession {
    pub actor: DerivedActor,
    pub client: Option<ActivityClient>,
    pub state: Option<DerivedSessionState>,
    /// The state in the server's own word.
    pub native_state: Option<String>,
    pub database: Option<String>,
    pub transaction_age_ms: Option<Counter>,
    pub statement: Option<SeenStatement>,
}

/// A statement of a session that the row of an incident shows.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(deny_unknown_fields)]
#[engine_owners(api = culprit_model)]
pub struct SeenStatement {
    /// The name that the polls give this one execution.
    pub identity: NativeIdentity,
    pub ran: WhenItRan,
    /// The key of the row in the same capture that has its text. `None` if the polls have it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub row: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[serde(rename_all = "kebab-case")]
#[engine_owners(api = culprit_model)]
pub enum WhenItRan {
    /// The session ran nothing, and this was its last one.
    Before,
    /// It ran, and others can have run in the same transaction before it.
    Then,
    /// It ran, and the transaction began with it.
    WholeTransaction,
}

/// What a row names as responsible besides statements and sessions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamedPart {
    pub kind: DerivedPartKind,
    pub shown_by: PartEvidence,
    pub name: PartName,
}

impl NamedPart {
    /// `opening` is the row that opened the case. It names the part itself, except for what a list has shown. Whoever worked
    /// for a job or for maintenance is a session, so a row alone can't say that.
    pub fn shown_in(self, opening: DiagnosticEvidenceRef) -> Result<ResponsiblePart> {
        let (proof, row) = match (self.shown_by, self.name.listed.as_deref()) {
            (PartEvidence::EngineReported, None) => (DerivedPartProof::EngineReported, opening),
            (PartEvidence::ReachedLimit, None) => (DerivedPartProof::ReachedLimit, opening),
            (PartEvidence::FoundByCheck, None) => (DerivedPartProof::FoundByCheck, opening),
            (PartEvidence::Listed, Some(Listed { at, row })) => {
                (DerivedPartProof::Listed { at: at.clone() }, row.clone())
            }
            (PartEvidence::Likely, None) => (DerivedPartProof::Likely, opening),
            (PartEvidence::RanAsParticipant | PartEvidence::Listed, None) | (_, Some(_)) => {
                return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
            }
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
            Self::StatementTransaction { .. } | Self::WholeTransaction => StatementEvidence::StatementTransaction,
            Self::AskedForIt => StatementEvidence::AskedForIt,
        }
    }
}

impl DerivedPartProof {
    pub fn kind(&self) -> PartEvidence {
        match self {
            Self::EngineReported => PartEvidence::EngineReported,
            Self::ReachedLimit => PartEvidence::ReachedLimit,
            Self::FoundByCheck => PartEvidence::FoundByCheck,
            Self::Listed { .. } => PartEvidence::Listed,
            Self::Likely => PartEvidence::Likely,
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
            Self::Contributors { .. } | Self::Unnamed { .. } | Self::Nobody { .. } => false,
        }
    }

    /// Everybody and everything that was declared. Each needs somebody who can name it.
    pub fn suspects(&self) -> &'static [Suspect] {
        match *self {
            Self::OneOf { who, .. } => who,
            Self::Contributors { .. } | Self::ItsSubject | Self::Unnamed { .. } | Self::Nobody { .. } => &[],
        }
    }
}

#[cfg(test)]
mod tests;
