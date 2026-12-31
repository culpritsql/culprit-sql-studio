//! What is responsible without being a statement or a session. It needs a proof as much as a statement does.
use super::{DerivedWhen, bounded, redaction::keep_name, statements::cited, utc};
use crate::DiagnosticEvidenceRef;
use culprit_model::{
    NativeIdentity, Result, derived_diagnosis::DerivedPartKind, dialect::grammar::GrammarProfile,
    error_detail::DeliveryProblem, hide_secrets, locate_error, redact::public,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// A job, a setting, a change, maintenance or a limit that evidence links to the cause. Reading a stored one passes the
/// same check as making one.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(try_from = "ResponsiblePartWire")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ResponsiblePart {
    kind: DerivedPartKind,
    /// Its name on the server.
    name: String,
    /// The server's own identity of it, if the name alone doesn't say which one.
    identity: Option<NativeIdentity>,
    /// The object it changed or worked on.
    object: Option<String>,
    /// What a setting or a limit was at that time.
    value: Option<String>,
    /// How much of it was in use then.
    reached: Option<String>,
    proof: DerivedPartProof,
    evidence: Vec<DiagnosticEvidenceRef>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResponsiblePartWire {
    kind: DerivedPartKind,
    name: String,
    identity: Option<NativeIdentity>,
    object: Option<String>,
    value: Option<String>,
    reached: Option<String>,
    proof: DerivedPartProof,
    evidence: Vec<DiagnosticEvidenceRef>,
}

/// How it is known to be responsible. That it changed shortly before is no proof.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum DerivedPartProof {
    /// The server itself names it as the reason.
    EngineReported,
    /// The use of it was measured, and it had reached what it allows.
    ReachedLimit,
    /// A check read it from the server and found the problem in it.
    FoundByCheck,
    /// A list of the server showed it at this time, and what the list says of it is enough.
    Listed { at: String },
    /// The server shows that it did what can be the reason. Nothing shows that it was the reason, so it never confirms a case.
    Likely,
    /// This participant worked for it, as seen at these times.
    RanAsParticipant { participant: String, when: Vec<DerivedWhen> },
}

impl TryFrom<ResponsiblePartWire> for ResponsiblePart {
    type Error = culprit_model::Error;
    fn try_from(wire: ResponsiblePartWire) -> Result<Self> {
        let ResponsiblePartWire { kind, name, identity, object, value, reached, proof, evidence } = wire;
        Self { kind, name, identity, object, value, reached, proof, evidence }.checked()
    }
}

impl ResponsiblePart {
    pub fn new(
        kind: DerivedPartKind,
        name: impl Into<String>,
        proof: DerivedPartProof,
        evidence: Vec<DiagnosticEvidenceRef>,
    ) -> Result<Self> {
        Self { kind, name: name.into(), identity: None, object: None, value: None, reached: None, proof, evidence }
            .checked()
    }

    /// The same part, with what else its proof says by now.
    pub fn proven_by(self, proof: DerivedPartProof) -> Result<Self> {
        Self { proof, ..self }.checked()
    }

    pub fn identified(self, identity: NativeIdentity) -> Result<Self> {
        Self { identity: Some(identity), ..self }.checked()
    }

    pub fn on(self, object: impl Into<String>) -> Result<Self> {
        Self { object: Some(object.into()), ..self }.checked()
    }

    pub fn at(self, value: impl Into<String>) -> Result<Self> {
        Self { value: Some(value.into()), ..self }.checked()
    }

    pub fn reached(self, used: impl Into<String>) -> Result<Self> {
        Self { reached: Some(used.into()), ..self }.checked()
    }

    /// The value of a setting or a limit is shown like its name, without a password that somebody put into it.
    pub(super) fn redact(&mut self, grammar: &GrammarProfile) {
        let Self { kind, name, identity, object, value, reached, proof, evidence } = self;
        public((kind, identity, evidence));
        match proof {
            DerivedPartProof::EngineReported
            | DerivedPartProof::ReachedLimit
            | DerivedPartProof::FoundByCheck
            | DerivedPartProof::Likely => {}
            DerivedPartProof::Listed { at } => public(at),
            DerivedPartProof::RanAsParticipant { participant, when } => public((participant, when)),
        }
        hide_secrets(std::iter::once(name).chain(value).chain(reached));
        keep_name(object, grammar);
    }

    pub fn kind(&self) -> DerivedPartKind {
        self.kind
    }
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn identity(&self) -> Option<&NativeIdentity> {
        self.identity.as_ref()
    }
    pub fn object(&self) -> Option<&str> {
        self.object.as_deref()
    }
    pub fn value(&self) -> Option<&str> {
        self.value.as_deref()
    }
    pub fn used(&self) -> Option<&str> {
        self.reached.as_deref()
    }
    pub fn proof(&self) -> &DerivedPartProof {
        &self.proof
    }
    pub fn evidence(&self) -> &[DiagnosticEvidenceRef] {
        &self.evidence
    }

    fn checked(self) -> Result<Self> {
        let limited = matches!(self.kind, DerivedPartKind::Setting | DerivedPartKind::ServiceLimit);
        let valid = bounded(&self.name)
            && self.identity.as_ref().is_none_or(NativeIdentity::is_valid)
            && [&self.object, &self.value, &self.reached].into_iter().flatten().all(|value| bounded(value))
            && (limited || (self.proof != DerivedPartProof::ReachedLimit && self.reached.is_none()))
            && match &self.proof {
                DerivedPartProof::RanAsParticipant { when, .. } => {
                    !when.is_empty() && when.iter().all(DerivedWhen::is_valid)
                }
                DerivedPartProof::Listed { at } => utc(at),
                DerivedPartProof::EngineReported
                | DerivedPartProof::ReachedLimit
                | DerivedPartProof::FoundByCheck
                | DerivedPartProof::Likely => true,
            }
            && cited(&self.evidence);
        valid.then_some(self).ok_or_else(|| locate_error!(DeliveryProblem::InvalidContract.error()))
    }

    /// Whether it can be the reason, and nothing confirms that it is.
    pub fn is_only_likely(&self) -> bool {
        self.proof == DerivedPartProof::Likely
    }

    /// The participant that worked for it.
    pub fn worker(&self) -> Option<&str> {
        match &self.proof {
            DerivedPartProof::RanAsParticipant { participant, .. } => Some(participant),
            DerivedPartProof::EngineReported
            | DerivedPartProof::ReachedLimit
            | DerivedPartProof::FoundByCheck
            | DerivedPartProof::Listed { .. }
            | DerivedPartProof::Likely => None,
        }
    }
}
