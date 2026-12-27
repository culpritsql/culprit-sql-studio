//! Who or what can be responsible for the troubles that only PostgreSQL has, and what a reader is told as long as nobody is found.
use culprit_model::{
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    message,
};
use culprit_protocol::derived_diagnosis::responsibility::{PartEvidence, Responsibility, StatementEvidence, Suspect};
/// Everybody waits for the same small part of shared memory.
pub const METADATA: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::MeasuredWork),
        Suspect::Session(Role::Contributor),
        Suspect::Session(Role::Holder),
    ],
    unknown: || message!("who.postgres.metadata"),
};

/// A replication slot was removed or fell too far behind.
pub const LOST_SLOT: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::FoundByCheck),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::EngineReported),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.postgres.slot"),
};

/// Something keeps old rows.
pub const OLD_ROWS: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementTransaction),
        Suspect::Session(Role::Holder),
        Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported),
    ],
    unknown: || message!("who.postgres.old_rows"),
};

/// A subscription counts errors.
pub const REPLICATION_ERRORS: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.postgres.replication"),
};

/// A checksum was wrong.
pub const DAMAGED_DATA: Responsibility = Responsibility::Nobody { reason: || message!("who.postgres.checksum") };

/// A log file couldn't be archived.
pub const ARCHIVING: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::FoundByCheck),
        Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported),
    ],
    unknown: || message!("who.postgres.archiving"),
};

/// A continuous aggregate is behind.
pub const LATE_REFRESH: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Job, PartEvidence::EngineReported),
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::FoundByCheck),
    ],
    unknown: || message!("who.postgres.refresh"),
};

/// A background job failed.
pub const BACKGROUND_JOB: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::Job, PartEvidence::EngineReported)],
    unknown: || message!("who.postgres.job"),
};
