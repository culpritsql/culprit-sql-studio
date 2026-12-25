//! Who or what can be responsible for the troubles that only YugabyteDB has, and what a reader is told as long as nobody is found.
use culprit_model::{
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    message,
};
use culprit_protocol::derived_diagnosis::responsibility::{PartEvidence, Responsibility, StatementEvidence, Suspect};
/// A request waits for DocDB.
pub const STORAGE_WAIT: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::MeasuredWork),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit),
        Suspect::Session(Role::Contributor),
    ],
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

/// A statement was ended.
pub const ENDED_QUERY: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::EngineReported),
        Suspect::Statement(StatementEvidence::MeasuredWork),
    ],
    unknown: || message!("who.yugabyte.ended"),
};
