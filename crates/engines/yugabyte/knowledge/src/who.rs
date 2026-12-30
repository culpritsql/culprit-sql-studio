//! Who or what can be responsible for the troubles that only YugabyteDB has, and what a reader is told as long as nobody is found.
use culprit_model::{
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    message,
};
use culprit_protocol::derived_diagnosis::responsibility::{PartEvidence, Responsibility, StatementEvidence, Suspect};
/// A request waits for DocDB.
pub const STORAGE_WAIT: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.yugabyte.storage"),
};

/// A tablet server reached its limit.
pub const MEMORY_LIMIT: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit),
        Suspect::Statement(StatementEvidence::StatementReservation),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.yugabyte.memory"),
};

/// A statement was ended. It's the one that had the trouble.
pub const ENDED_QUERY: Responsibility = Responsibility::Unnamed { missing: || message!("who.yugabyte.ended") };

/// Statements were ended because of the size of their temporary files.
pub const TEMPORARY_FILES: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::EngineReported),
        Suspect::Statement(StatementEvidence::MeasuredWork),
    ],
    unknown: || message!("who.yugabyte.ended"),
};
