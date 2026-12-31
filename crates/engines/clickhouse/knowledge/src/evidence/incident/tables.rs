//! What ClickHouse's tables say about a replica, a mutation, a queue, an asynchronous insert or a materialized view, and a
//! distributed query that got slower.
use super::*;
use crate::{evidence::async_failures::AsyncInsertStatus, questions::RECORDED_EXECUTION, who};
use culprit_check_kit::{incident_limit::IncidentLimit, named_parts::Names};
use culprit_model::derived_diagnosis::DerivedPartKind;
use culprit_protocol::{
    derived_diagnosis::responsibility::{PartEvidence, PartName},
    diagnostic_revision::{AfterRestart, IncidentRecovery, TroubleOf},
    recipes::Asks,
};
use std::time::Duration;

const REPLICA_DELAY_SECONDS: u64 = 300;

fn seconds(from: u64, until: u64) -> Option<Duration> {
    until.checked_sub(from).map(Duration::from_secs)
}

pub const MUTATION_FAILURE: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::OPERATIONAL,
    asks: Asks::OwnReport,
    // The server tries it again by itself.
    limit: IncidentLimit::STILL_FAILS,
    responsible: who::BACKGROUND_WORK,
    names: &[Names::Part {
        kind: DerivedPartKind::Maintenance,
        shown_by: PartEvidence::EngineReported,
        name: |row| {
            let ClickHouseObservation::Mutation(row) = row else { return None };
            Some(PartName::new(&row.mutation_id).on(format!("{}.{}", row.database, row.table)))
        },
    }],
    over: IncidentRecovery::Listed(AfterRestart::GoesOn),
    shown_by: |row| {
        let ClickHouseObservation::Mutation(row) = row else { return None };
        (row.last_failure_seconds > 0 && !row.latest_failed_part.is_empty())
            .then(|| Extent::lasting(seconds(row.created_seconds, row.last_failure_seconds)))
    },
    words: InClickHouse {
        title: || message!("provider.clickhouse.incident.mutationfailure.title"),
        next_step: || message!("provider.clickhouse.incident.mutationfailure.followup"),
        severity: Severity::Medium,
        own_work: ItsOwnWork::No,
    },
};

pub const REPLICA_SESSION_EXPIRED: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::OPERATIONAL,
    asks: Asks::OwnReport,
    // After a restart of Keeper, a replica needs a moment for its new session.
    limit: IncidentLimit::STILL_FAILS,
    responsible: who::CLUSTER,
    names: &[],
    over: IncidentRecovery::Listed(AfterRestart::Over),
    shown_by: |row| replica(row, |row| row.is_session_expired == 1),
    words: InClickHouse {
        title: || message!("provider.clickhouse.incident.replicasessionexpired.title"),
        next_step: || message!("provider.clickhouse.incident.replicasessionexpired.followup"),
        severity: Severity::High,
        own_work: ItsOwnWork::No,
    },
};

pub const REPLICA_READ_ONLY: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::OPERATIONAL,
    asks: Asks::OwnReport,
    // After a restart of Keeper, a replica needs a moment for its new session.
    limit: IncidentLimit::STILL_FAILS,
    responsible: who::CLUSTER,
    names: &[],
    over: IncidentRecovery::Listed(AfterRestart::GoesOn),
    shown_by: |row| replica(row, |row| row.is_session_expired != 1 && row.is_readonly == 1),
    words: InClickHouse {
        title: || message!("provider.clickhouse.incident.replicareadonly.title"),
        next_step: || message!("provider.clickhouse.incident.replicareadonly.followup"),
        severity: Severity::High,
        own_work: ItsOwnWork::No,
    },
};

pub const REPLICA_DELAY: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::OPERATIONAL,
    asks: Asks::OwnReport,
    limit: IncidentLimit::Decided("the replica is behind by its own limit"),
    responsible: who::LATE_REPLICA,
    names: &[],
    over: IncidentRecovery::Listed(AfterRestart::GoesOn),
    shown_by: |row| {
        // One that takes no writes is of a kind that comes before this one.
        replica(row, |row| row.queue_size > 0 && row.absolute_delay >= REPLICA_DELAY_SECONDS)
    },
    words: InClickHouse {
        title: || message!("provider.clickhouse.incident.lag.title"),
        next_step: || message!("provider.clickhouse.incident.lag.followup"),
        severity: Severity::Medium,
        own_work: ItsOwnWork::No,
    },
};

fn replica(row: &ClickHouseObservation, is_in_trouble: fn(&ClickHouseReplica) -> bool) -> Option<Extent> {
    let ClickHouseObservation::Replica(row) = row else { return None };
    let readonly = row.readonly_start_seconds.and_then(|start| seconds(start, row.read_seconds));
    // An older server only says how far the replica is behind.
    let behind = (row.queue_size > 0).then(|| Duration::from_secs(row.absolute_delay));
    is_in_trouble(row).then(|| Extent::lasting(readonly.or(behind)))
}

pub const REPLICATION_RETRY: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::OPERATIONAL,
    asks: Asks::OwnReport,
    // The server tries it again by itself.
    limit: IncidentLimit::STILL_FAILS,
    responsible: who::BACKGROUND_WORK,
    names: &[Names::Part {
        kind: DerivedPartKind::Maintenance,
        shown_by: PartEvidence::EngineReported,
        name: |row| {
            let ClickHouseObservation::ReplicationTask(row) = row else { return None };
            Some(PartName::new(&row.node_name).on(format!("{}.{}", row.database, row.table)))
        },
    }],
    over: IncidentRecovery::Listed(AfterRestart::GoesOn),
    shown_by: |row| {
        let ClickHouseObservation::ReplicationTask(row) = row else { return None };
        (row.has_exception == 1 && row.num_tries > 0)
            .then(|| Extent::lasting(seconds(row.created_seconds, row.attempted_seconds)))
    },
    words: InClickHouse {
        title: || message!("provider.clickhouse.incident.replicationretry.title"),
        next_step: || message!("provider.clickhouse.incident.replicationretry.followup"),
        severity: Severity::Medium,
        own_work: ItsOwnWork::No,
    },
};

pub const DISTRIBUTED_SEND_BLOCKED: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::OPERATIONAL,
    asks: Asks::OwnReport,
    limit: IncidentLimit::Once("rows don't reach the other nodes"),
    responsible: who::BLOCKED_SENDS,
    names: &[],
    over: IncidentRecovery::Listed(AfterRestart::GoesOn),
    shown_by: |row| {
        let ClickHouseObservation::DistributedQueue(row) = row else { return None };
        (row.is_blocked == 1 && row.data_files > 0).then(|| Extent::times(1))
    },
    words: InClickHouse {
        title: || message!("provider.clickhouse.incident.distributed.title"),
        next_step: || message!("provider.clickhouse.incident.distributed.followup"),
        severity: Severity::High,
        own_work: ItsOwnWork::No,
    },
};

// One insert or one report that has more work than usual is nothing. The logs don't say how many runs there were, so a share
// can't be asked for.

pub const ASYNC_INSERT_FAILURE: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::OPERATIONAL,
    asks: RECORDED_EXECUTION,
    limit: IncidentLimit::SAME_EVENT,
    responsible: who::FAILED_QUERY,
    names: &[],
    over: IncidentRecovery::Listed(AfterRestart::GoesOn),
    shown_by: |row| {
        let ClickHouseObservation::AsyncInsert(row) = row else { return None };
        matches!(row.outcome(), Some(AsyncInsertStatus::ParsingError | AsyncInsertStatus::FlushError))
            .then(|| Extent::times(1))
    },
    words: InClickHouse {
        title: || message!("provider.clickhouse.incident.asyncinsertfailure.title"),
        next_step: || message!("provider.clickhouse.incident.asyncinsertfailure.followup"),
        severity: Severity::Medium,
        own_work: ItsOwnWork::No,
    },
};

pub const MATERIALIZED_VIEW_FAILURE: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::OPERATIONAL,
    asks: RECORDED_EXECUTION,
    limit: IncidentLimit::SAME_EVENT,
    responsible: who::FAILED_QUERY,
    names: &[],
    over: IncidentRecovery::Listed(AfterRestart::GoesOn),
    shown_by: |row| {
        let ClickHouseObservation::ViewEvent(row) = row else { return None };
        (row.exception_code > 0).then(|| Extent::times(1))
    },
    words: InClickHouse {
        title: || message!("provider.clickhouse.incident.view_failure.title"),
        next_step: || message!("provider.clickhouse.incident.view_failure.followup"),
        severity: Severity::Medium,
        own_work: ItsOwnWork::No,
    },
};

pub const SLOW_MATERIALIZED_VIEW: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::OPERATIONAL,
    asks: RECORDED_EXECUTION,
    limit: IncidentLimit::SAME_EVENT,
    responsible: who::SLOW_VIEW,
    names: &[Names::Part {
        kind: DerivedPartKind::Maintenance,
        shown_by: PartEvidence::EngineReported,
        name: |row| {
            let ClickHouseObservation::ViewEvent(row) = row else { return None };
            row.did_the_work().then(|| PartName::new(&row.view_name).on(&row.view_target))
        },
    }],
    over: IncidentRecovery::Listed(AfterRestart::GoesOn),
    shown_by: |row| {
        let ClickHouseObservation::ViewEvent(row) = row else { return None };
        (row.exception_code <= 0).then(|| Extent::times(1))
    },
    words: InClickHouse {
        title: || message!("provider.clickhouse.incident.view_slow.title"),
        next_step: || message!("provider.clickhouse.incident.view_slow.followup"),
        severity: Severity::Medium,
        own_work: ItsOwnWork::No,
    },
};

pub const DISTRIBUTED_QUERY_REGRESSION: ClickHouseKind = ClickHouseKind {
    of: TroubleOf::Database,
    opened_by: crate::questions::OPERATIONAL,
    asks: RECORDED_EXECUTION,
    limit: IncidentLimit::SLOWER,
    responsible: who::SLOWER_QUERY,
    names: &[Names::Statement(|row| {
        let ClickHouseObservation::DistributedRegression(row) = row else { return None };
        row.part_of_the_query()
    })],
    over: IncidentRecovery::Listed(AfterRestart::GoesOn),
    shown_by: |row| {
        let ClickHouseObservation::DistributedRegression(row) = row else { return None };
        Some(row.more_time())
    },
    words: InClickHouse {
        title: || message!("provider.clickhouse.incident.regression.title"),
        next_step: || message!("provider.clickhouse.incident.regression.followup"),
        severity: Severity::Medium,
        own_work: ItsOwnWork::No,
    },
};
