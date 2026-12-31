//! Who or what can be responsible for the troubles that only YugabyteDB has, and what a reader is told as long as nobody is found.
use culprit_model::{
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    message,
};
use culprit_protocol::derived_diagnosis::responsibility::{PartEvidence, Responsibility, Suspect};

/// A request waits for DocDB. The samples of the node say for whom else it worked.
pub const STORAGE_WAIT: Responsibility =
    Responsibility::OneOf { who: &[Suspect::Session(Role::Contributor)], unknown: || message!("who.yugabyte.storage") };

/// A tablet server reached its limit.
pub const MEMORY_LIMIT: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit)],
    unknown: || message!("who.yugabyte.memory"),
};

/// A process was killed or crashed. It's the one that had the trouble, and others can have used the memory that it needed.
pub const ENDED_QUERY: Responsibility =
    Responsibility::OneOf { who: &[Suspect::Session(Role::Contributor)], unknown: || message!("who.yugabyte.ended") };

/// Statements were ended because of the size of their temporary files.
pub const TEMPORARY_FILES: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::Setting, PartEvidence::EngineReported)],
    unknown: || message!("who.yugabyte.ended"),
};
