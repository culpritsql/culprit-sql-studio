//! Queries that ended with an error. The log of finished queries has each of them, and how often its kind ran.
use super::*;
use crate::{questions::RECORDED_EXECUTION, who};
use culprit_check_kit::incident_limit::{FailureLimit, IncidentLimit};
use culprit_protocol::{
    derived_diagnosis::responsibility::Responsibility,
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
};

const fn failure(
    limit: IncidentLimit,
    responsible: Responsibility,
    after_restart: AfterRestart,
    shown_by: fn(&ClickHouseObservation) -> Option<Extent>,
    title: fn() -> Message,
    next_step: fn() -> Message,
) -> ClickHouseKind {
    ClickHouseKind {
        of: TroubleOf::Database,
        opened_by: crate::questions::OPERATIONAL,
        asks: RECORDED_EXECUTION,
        limit,
        responsible,
        // The error says which limit it was, and neither its value nor how much was in use.
        names: &[],
        over: IncidentRecovery::Listed(after_restart),
        shown_by,
        words: InClickHouse {
            title,
            next_step,
            severity: Severity::Medium,
            own_work: ItsOwnWork::No,
        },
    }
}

// The process is started with its own memory, its own queues and its own locks.
pub const MEMORY_LIMIT: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::FAILED_QUERY,
    AfterRestart::Over,
    |row| failed(row, ClickHouseIncident::MemoryLimit),
    || message!("provider.clickhouse.incident.memorylimit.title"),
    || message!("provider.clickhouse.incident.memorylimit.followup"),
);

pub const CONCURRENCY_LIMIT: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::FAILED_QUERY,
    AfterRestart::Over,
    |row| failed(row, ClickHouseIncident::ConcurrencyLimit),
    || message!("provider.clickhouse.incident.concurrencylimit.title"),
    || message!("provider.clickhouse.incident.concurrencylimit.followup"),
);

pub const TASK_SCHEDULING_FAILURE: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::FAILED_QUERY,
    AfterRestart::Over,
    |row| failed(row, ClickHouseIncident::TaskSchedulingFailure),
    || message!("provider.clickhouse.incident.scheduling.title"),
    || message!("provider.clickhouse.incident.scheduling.followup"),
);

pub const DEADLOCK_AVOIDED: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::FAILED_QUERY,
    AfterRestart::Over,
    |row| failed(row, ClickHouseIncident::DeadlockAvoided),
    || message!("provider.clickhouse.incident.deadlock_avoided.title"),
    || message!("provider.clickhouse.incident.deadlock_avoided.followup"),
);

pub const TIMEOUT: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::FAILED_QUERY,
    AfterRestart::Over,
    |row| failed(row, ClickHouseIncident::Timeout),
    || message!("provider.clickhouse.incident.timeout.title"),
    || message!("provider.clickhouse.incident.timeout.followup"),
);

// Parts and disks are saved.
pub const PARTS_LIMIT: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::PARTS,
    AfterRestart::GoesOn,
    |row| failed(row, ClickHouseIncident::PartsLimit),
    || message!("provider.clickhouse.incident.partslimit.title"),
    || message!("provider.clickhouse.incident.partslimit.followup"),
);

pub const DISK_SPACE: ClickHouseKind = failure(
    IncidentLimit::Once("a disk has no space left"),
    who::FAILED_QUERY,
    AfterRestart::GoesOn,
    |row| failed(row, ClickHouseIncident::DiskSpace),
    || message!("provider.clickhouse.incident.diskspace.title"),
    || message!("provider.clickhouse.incident.diskspace.followup"),
);

// Another server has it.
pub const KEEPER: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::CLUSTER,
    AfterRestart::GoesOn,
    |row| failed(row, ClickHouseIncident::Keeper),
    || message!("provider.clickhouse.incident.keeper.title"),
    || message!("provider.clickhouse.incident.keeper.followup"),
);

pub const REPLICA_UNAVAILABLE: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::CLUSTER,
    AfterRestart::GoesOn,
    |row| failed(row, ClickHouseIncident::ReplicaUnavailable),
    || message!("provider.clickhouse.incident.replicaunavailable.title"),
    || message!("provider.clickhouse.incident.replicaunavailable.followup"),
);

pub const NETWORK_FAILURE: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::CLUSTER,
    AfterRestart::GoesOn,
    |row| failed(row, ClickHouseIncident::NetworkFailure),
    || message!("provider.clickhouse.incident.networkfailure.title"),
    || message!("provider.clickhouse.incident.networkfailure.followup"),
);

// The query, the data or a setting is the reason, and all of them are the same afterwards.
pub const REJECTED_QUERY: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::FAILED_QUERY,
    AfterRestart::GoesOn,
    |row| failed(row, ClickHouseIncident::RejectedQuery),
    || message!("provider.clickhouse.incident.rejectedquery.title"),
    || message!("provider.clickhouse.incident.rejectedquery.followup"),
);

pub const QUERY_LIMIT: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::FAILED_QUERY,
    AfterRestart::GoesOn,
    |row| failed(row, ClickHouseIncident::QueryLimit),
    || message!("provider.clickhouse.incident.querylimit.title"),
    || message!("provider.clickhouse.incident.querylimit.followup"),
);

pub const READ_ONLY_WRITE: ClickHouseKind = failure(
    IncidentLimit::Failures(FailureLimit::STATEMENT),
    who::FAILED_QUERY,
    AfterRestart::GoesOn,
    |row| failed(row, ClickHouseIncident::ReadOnlyWrite),
    || message!("provider.clickhouse.incident.readonlywrite.title"),
    || message!("provider.clickhouse.incident.readonlywrite.followup"),
);

fn failed(row: &ClickHouseObservation, incident: ClickHouseIncident) -> Option<Extent> {
    let ClickHouseObservation::Failure(row) = row else { return None };
    (ClickHouseIncident::from_exception_name(&row.exception_name) == Some(incident))
        .then(|| row.counted.map_or_else(Extent::default, |counted| Extent::failed(counted.failures, counted.runs)))
}

impl ClickHouseIncident {
    pub fn from_exception_name(name: &str) -> Option<Self> {
        if matches!(name, "QUERY_WAS_CANCELLED" | "QUERY_WAS_CANCELLED_BY_CLIENT") {
            return None;
        }
        Some(explained(name).map_or(Self::RejectedQuery, |(_, incident)| incident))
    }
}

/// The exception under the name that ClickHouse gives it, when it has an incident of its own.
pub(super) fn explained(name: &str) -> Option<(&'static str, ClickHouseIncident)> {
    use ClickHouseIncident::*;
    const EXPLAINED: &[(&str, ClickHouseIncident)] = &[
        ("TOO_MANY_ROWS", QueryLimit),
        ("TOO_MANY_BYTES", QueryLimit),
        ("QUOTA_EXCEEDED", QueryLimit),
        ("TOO_SLOW", QueryLimit),
        ("NO_ACTIVE_REPLICAS", ReplicaUnavailable),
        ("TOO_FEW_LIVE_REPLICAS", ReplicaUnavailable),
        ("ALL_REPLICAS_ARE_STALE", ReplicaUnavailable),
        ("NETWORK_ERROR", NetworkFailure),
        ("ALL_CONNECTION_TRIES_FAILED", NetworkFailure),
        ("CANNOT_READ_FROM_SOCKET", NetworkFailure),
        ("READONLY", ReadOnlyWrite),
        ("TABLE_IS_READ_ONLY", ReadOnlyWrite),
        ("MEMORY_LIMIT_EXCEEDED", MemoryLimit),
        ("MEMORY_LIMIT_EXCEEDED_FOR_USER", MemoryLimit),
        ("TOO_MANY_PARTS", PartsLimit),
        ("TOO_MANY_SIMULTANEOUS_QUERIES", ConcurrencyLimit),
        ("TOO_MANY_SIMULTANEOUS_QUERIES_FOR_USER", ConcurrencyLimit),
        ("CANNOT_SCHEDULE_TASK", TaskSchedulingFailure),
        ("DEADLOCK_AVOIDED", DeadlockAvoided),
        ("TIMEOUT_EXCEEDED", Timeout),
        ("SOCKET_TIMEOUT", Timeout),
        ("NOT_ENOUGH_SPACE", DiskSpace),
        ("CANNOT_RESERVE", DiskSpace),
        ("KEEPER_EXCEPTION", Keeper),
        ("NO_ZOOKEEPER", Keeper),
    ];
    EXPLAINED.iter().copied().find(|(known, _)| *known == name)
}
