//! How a trouble names who or what is responsible for it: a session, a job, a limit, a setting or the server's own
//! maintenance.
//!
//! Each kind of incident says it once, beside its rule. What a kind declares as responsible and nothing can name is a
//! promise that no report keeps, so the tests of an engine look for it.
use culprit_model::derived_diagnosis::{DerivedPartKind, DerivedParticipantRole};
use culprit_protocol::derived_diagnosis::responsibility::{
    Named, NamedPart, NamedSession, PartEvidence, PartName, SeenSession, StatementPart,
};

/// One suspect of a kind of incident, and how its row or its case names it. Each answers only with what the server says,
/// and `None` if it doesn't say it this time. Then nobody is named.
pub enum Names<Seen: ?Sized> {
    Part {
        kind: DerivedPartKind,
        shown_by: PartEvidence,
        name: fn(&Seen) -> Option<PartName>,
    },
    Session {
        role: DerivedParticipantRole,
        session: fn(&Seen) -> Option<SeenSession>,
    },
    /// The part that the statement had which the incident is about.
    Statement(fn(&Seen) -> Option<StatementPart>),
}

impl<Seen: ?Sized> Names<Seen> {
    fn named(&self, seen: &Seen) -> Option<Named> {
        Some(match self {
            Self::Part { kind, shown_by, name } => {
                Named::Part(NamedPart { kind: *kind, shown_by: *shown_by, name: name(seen)? })
            }
            Self::Session { role, session } => {
                Named::Session(Box::new(NamedSession { role: *role, session: session(seen)? }))
            }
            Self::Statement(part) => Named::Statement(part(seen)?),
        })
    }
}

pub fn named_by<Seen: ?Sized>(names: &[Names<Seen>], seen: &Seen) -> Vec<Named> {
    names.iter().filter_map(|suspect| suspect.named(seen)).collect()
}
