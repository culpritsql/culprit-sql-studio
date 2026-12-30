//! Who or what can be responsible for the troubles that only ClickHouse has, and what a reader is told as long as nobody
//! is found.
use culprit_model::{
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    message,
};
use culprit_protocol::derived_diagnosis::responsibility::{PartEvidence, Responsibility, StatementEvidence, Suspect};

/// A node is short of something.
pub const NODE_LOAD: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.clickhouse.node"),
};

/// A node uses all that its control group gives it.
pub const NODE_LIMIT: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit),
        Suspect::Statement(StatementEvidence::MeasuredWork),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.clickhouse.node"),
};

/// A table has too many parts, or its merges don't keep up.
pub const PARTS: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.clickhouse.parts"),
};

/// A disk is nearly full.
pub const DISK: Responsibility = Responsibility::Unnamed { missing: || message!("who.clickhouse.disk") };

/// A query ended with an error.
pub const FAILED_QUERY: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.clickhouse.failed"),
};

/// A query waited for something that others had.
pub const WAITING_QUERY: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementReservation),
        Suspect::Session(Role::Holder),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.clickhouse.waiting"),
};

/// A replica or a distributed table doesn't keep up.
pub const REPLICATION: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.clickhouse.replication"),
};

/// The server can't change the rows of a table as somebody asked it to.
pub const MUTATION: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.clickhouse.replication"),
};

/// A server lost another one or Keeper.
pub const CLUSTER: Responsibility = Responsibility::Nobody { reason: || message!("who.clickhouse.cluster") };

/// Everything that ClickHouse reported about its own health. Each condition declares the same for itself.
pub const HEALTH: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.clickhouse.health"),
};
