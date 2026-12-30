//! How a trouble names what is responsible for it without being a statement or a session: a job, a limit, a setting or the
//! server's own maintenance.
//!
//! Each kind of incident says it once, beside its rule. What a kind declares as responsible and nothing can name is a
//! promise that no report keeps, so the tests of an engine look for it.
use culprit_model::derived_diagnosis::DerivedPartKind;
use culprit_protocol::derived_diagnosis::responsibility::{NamedPart, PartEvidence, PartName};

/// One suspect of a kind of incident, and how its row or its case names it.
pub struct NamesPart<Seen: ?Sized> {
    pub kind: DerivedPartKind,
    pub shown_by: PartEvidence,
    /// Only what the server says. `None` if it doesn't say it this time, and then nobody is named.
    pub name: fn(&Seen) -> Option<PartName>,
}

pub fn named_by<Seen: ?Sized>(names: &[NamesPart<Seen>], seen: &Seen) -> Vec<NamedPart> {
    let named =
        |part: &NamesPart<Seen>| Some(NamedPart { kind: part.kind, shown_by: part.shown_by, name: (part.name)(seen)? });
    names.iter().filter_map(named).collect()
}
