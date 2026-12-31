//! Who or what can be responsible for the troubles that only ClickHouse has, and what a reader is told as long as nobody
//! is found.
use culprit_model::{
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    message,
};
use culprit_protocol::derived_diagnosis::responsibility::{PartEvidence, Responsibility, StatementEvidence, Suspect};

/// The jobs of a node waited for its threads.
pub const BUSY_WORKERS: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork)],
    unknown: || message!("who.clickhouse.workers"),
};

/// A node uses all that its control group gives it.
pub const NODE_LIMIT: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit)],
    unknown: || message!("who.clickhouse.node"),
};

/// The merges of a node don't keep up.
pub const LATE_MERGES: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork)],
    unknown: || message!("who.clickhouse.merges"),
};

/// A table has too many parts.
pub const PARTS: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.clickhouse.parts"),
};

/// A disk is nearly full.
pub const DISK: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.clickhouse.disk"),
};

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

/// A distributed query got slower.
pub const SLOWER_QUERY: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork)],
    unknown: || message!("who.clickhouse.slower_query"),
};

/// A materialized view is slow. ClickHouse runs it with every insert into its table, so it holds all of them up.
pub const SLOW_VIEW: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported)],
    unknown: || message!("who.clickhouse.slow_view"),
};

/// A replica doesn't keep up.
pub const LATE_REPLICA: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork)],
    unknown: || message!("who.clickhouse.late_replica"),
};

/// A distributed table doesn't send its rows any more, because somebody stopped it.
pub const BLOCKED_SENDS: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::AskedForIt)],
    unknown: || message!("who.clickhouse.sends"),
};

/// The server can't finish something that it does later by itself: a mutation that somebody asked for, or the work of a
/// replica.
pub const BACKGROUND_WORK: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported)],
    unknown: || message!("who.clickhouse.replication"),
};

/// A server lost another one or Keeper.
pub const CLUSTER: Responsibility = Responsibility::Nobody { reason: || message!("who.clickhouse.cluster") };

/// Everything that ClickHouse reported about its own health. Each condition declares the same for itself.
pub const HEALTH: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.clickhouse.health"),
};
