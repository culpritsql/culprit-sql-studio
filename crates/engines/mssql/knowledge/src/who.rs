//! Who or what can be responsible for the troubles that only SQL Server has, and what a reader is told as long as nobody is found.
use culprit_model::{
    derived_diagnosis::{DerivedPartKind, DerivedParticipantRole as Role},
    message,
};
use culprit_protocol::derived_diagnosis::responsibility::{PartEvidence, Responsibility, StatementEvidence, Suspect};
/// A request waits for memory to run in.
pub const MEMORY: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementReservation),
        Suspect::Session(Role::Holder),
        Suspect::Session(Role::Contributor),
        Suspect::Part(DerivedPartKind::Setting, PartEvidence::FoundByCheck),
    ],
    unknown: || message!("who.mssql.memory"),
};

/// A request waits for its turn to compile.
pub const COMPILING: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::MeasuredWork),
        Suspect::Statement(StatementEvidence::RunningTask),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.mssql.compiling"),
};

/// The service slows down writes to the log.
pub const LOG_RATE: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::EngineReported),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit),
        Suspect::Statement(StatementEvidence::MeasuredWork),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.mssql.log_rate"),
};

/// Somebody waits for a page.
pub const PAGE: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::RunningTask),
        Suspect::Statement(StatementEvidence::MeasuredWork),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit),
        Suspect::Session(Role::Holder),
    ],
    unknown: || message!("who.mssql.page"),
};

/// The server ran out of memory.
pub const OUT_OF_MEMORY: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementReservation),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::EngineReported),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.mssql.out_of_memory"),
};

/// An event session recorded a failure.
pub const RECORDED_EVENT: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::EngineReported),
        Suspect::Session(Role::IntermediateBlocker),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.mssql.event"),
};

/// A transaction keeps old row versions.
pub const VERSIONS: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::StatementTransaction), Suspect::Session(Role::Holder)],
    unknown: || message!("who.mssql.versions"),
};

/// A session fills tempdb.
pub const TEMPORARY_SPACE: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.mssql.temporary_space"),
};

/// Query Store says that executions were stopped or failed.
pub const STOPPED_EXECUTIONS: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::MeasuredWork),
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::EngineReported),
    ],
    unknown: || message!("who.mssql.stopped"),
};

/// A replica no longer gets data.
pub const SUSPENDED_MOVEMENT: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::EngineReported),
        Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported),
        Suspect::Session(Role::Contributor),
    ],
    unknown: || message!("who.mssql.movement"),
};

/// A job of SQL Server Agent failed.
pub const AGENT_JOB: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::Job, PartEvidence::EngineReported)],
    unknown: || message!("who.mssql.job"),
};

/// The log can't be reused.
pub const LOG_REUSE: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported),
        Suspect::Statement(StatementEvidence::StatementTransaction),
        Suspect::Session(Role::Holder),
    ],
    unknown: || message!("who.mssql.log_reuse"),
};

/// The database reached a limit of its service tier.
pub const TIER_LIMIT: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::ReachedLimit),
        Suspect::Statement(StatementEvidence::MeasuredWork),
    ],
    unknown: || message!("who.mssql.tier"),
};

/// Statements wait for each other's rows in one index.
pub const HOT_ROWS: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::StatementTransaction),
        Suspect::Session(Role::HeadBlocker),
        Suspect::Session(Role::Holder),
    ],
    unknown: || message!("who.mssql.hot_rows"),
};

/// A statement took so many locks that SQL Server locked the whole table for it.
pub const ESCALATIONS: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork)],
    unknown: || message!("who.mssql.escalations"),
};

/// Pages of the database can't be read any more.
pub const DAMAGED_PAGES: Responsibility = Responsibility::Nobody { reason: || message!("who.mssql.damaged_pages") };
