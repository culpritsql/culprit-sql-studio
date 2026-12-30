//! Who or what can be responsible for the troubles that only SQL Server has, and what a reader is told as long as nobody is found.
use culprit_check_kit::who::or_had_the_lock;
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
    ],
    unknown: || message!("who.mssql.memory"),
};

/// A request waits for its turn to compile. `sys.dm_exec_query_optimizer_memory_gateways` counts those who compile at each
/// gateway and names none of them. `sys.dm_exec_requests` doesn't say who it is either: in 20 looks at a SQL Server 2022
/// whose gateways were full, each of the 180 requests had a `plan_handle`, those that waited to compile too, and `status`,
/// `command`, `wait_type` and a growing `cpu_time` fit a request that runs just as well.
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
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.mssql.log_rate"),
};

/// Somebody waits for a page.
pub const PAGE: Responsibility = Responsibility::OneOf {
    who: &[
        Suspect::Statement(StatementEvidence::RunningTask),
        Suspect::Statement(StatementEvidence::MeasuredWork),
        Suspect::Session(Role::Holder),
    ],
    unknown: || message!("who.mssql.page"),
};

/// The server ran out of memory.
pub const OUT_OF_MEMORY: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::ServiceLimit, PartEvidence::EngineReported)],
    unknown: || message!("who.mssql.out_of_memory"),
};

/// An event session recorded a failure. If the statement didn't get a lock, whoever held that lock is responsible.
pub const RECORDED_EVENT: Responsibility = Responsibility::OneOf {
    who: &or_had_the_lock::<1, 7>([Suspect::Session(Role::IntermediateBlocker)]),
    unknown: || message!("who.mssql.event"),
};

/// A transaction keeps old row versions. The row has no time of its request, so it can't show that the transaction began
/// with the statement.
pub const VERSIONS: Responsibility =
    Responsibility::OneOf { who: &[Suspect::Session(Role::Retainer)], unknown: || message!("who.mssql.versions") };

/// A session fills tempdb.
pub const TEMPORARY_SPACE: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Statement(StatementEvidence::MeasuredWork), Suspect::Session(Role::Contributor)],
    unknown: || message!("who.mssql.temporary_space"),
};

/// A replica no longer gets data.
pub const SUSPENDED_MOVEMENT: Responsibility = Responsibility::OneOf {
    who: &[Suspect::Part(DerivedPartKind::Maintenance, PartEvidence::EngineReported)],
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
