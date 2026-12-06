//! Positive provider verdicts from a sealed source. Classification never opens a connection.
use crate::telemetry::{
    MARIADB_GALERA_SOURCE, MSSQL_AGENT_HISTORY_SOURCE, MYSQL_DIGEST_SOURCE, MYSQL_GROUP_MEMBERS_SOURCE, valid_key,
};
mod mssql;
mod postgres;
mod recovery;
mod replication;
mod sequences;
use super::{
    CollectionDescription, CounterIncidentInterval, Deserialize, NativeRecordIdentity, ObservationBody,
    ObservationBounds, ReplicationPressureTrigger, Serialize, TS, TelemetryRecord,
};
use crate::telemetry::diagnostics::positive;
use crate::telemetry::replication_trends::ReplicationMemberReceipt;
use crate::telemetry::{
    CounterNature, CounterUnit, MARIADB_THREAD_POOL_GROUPS, MysqlConnectionRefusalInterval, MysqlDigestRegression,
    PostgresErrorInterval, ReplicationMemberInterval, TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
    TIMESCALE_JOB_RUNS_SOURCE, TimescaleRelationLabel, YB_SERVERS_METRICS_SOURCE, YB_TERMINATED_QUERIES_SOURCE,
    YSQL_ASH_SOURCE, YsqlStorageRequest, YsqlStorageWaitEvidence, replication,
};
use crate::{EngineId, MeasurementScope, TerminationReason};
use culprit_model::valid_digest;
use culprit_mysql_knowledge::{
    innodb_purge::InnodbPurgeBacklog, innodb_waits::InnodbWaitInterval, operations::INNODB_METRICS,
};
use culprit_postgres_knowledge::{
    incident_history::counter_events::{CounterFailure, FailurePopulation, OriginalCounters, qualified_sequence},
    timescale::jobs::evidence::SchedulerIncident,
};
use culprit_protocol::canonical_time;
use culprit_yugabyte_knowledge::evidence::incidents::TrackedMemoryOriginal;
pub use postgres::PostgresCleanupPin;
pub(in crate::telemetry) use postgres::PostgresCleanupRoster;
pub use replication::{MysqlPurgedGtids, ReplicationIncident, mysql_purged_gtids_from_observation};
mod verdict;
pub use verdict::OriginalObservationVerdict;

mod source;
pub use source::ProviderIncidentSource;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum ProviderIncident {
    MysqlDigestRegression {
        regression: Box<MysqlDigestRegression>,
    },
    PostgresCleanupHorizon {
        pin: Box<PostgresCleanupPin>,
    },
    ConnectionRefusals {
        interval: Box<MysqlConnectionRefusalInterval>,
    },
    InnodbPurgeBacklog {
        crossing: Box<InnodbPurgeBacklog>,
    },
    InnodbWaits {
        interval: Box<InnodbWaitInterval>,
    },
    PostgresReplicationErrors {
        interval: Box<PostgresErrorInterval>,
    },
    ReplicationMemberChange {
        interval: Box<ReplicationMemberInterval>,
    },
    ReplicationPressure {
        trigger: Box<ReplicationPressureTrigger>,
    },
    SequenceBoundary {
        sequence: String,
        /// Older boundary records carry zero remaining steps in their discriminator alone.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        remaining_steps: Option<std::num::NonZeroU16>,
    },
    AutoIncrementBoundary {
        column: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        #[ts(optional)]
        remaining_steps: Option<std::num::NonZeroU16>,
    },
    ChecksumFailure {
        at: String,
    },
    ArchiveFailure {
        at: String,
        wal: String,
    },
    Replication {
        problem: ReplicationIncident,
    },
    YsqlStorageWait {
        request: Box<YsqlStorageRequest>,
    },
    TserverMemoryLimit {
        node: String,
    },
    YsqlTermination {
        node: String,
        reason: TerminationReason,
        ended_at: String,
    },
    TimescaleMaterializationLate {
        view: TimescaleRelationLabel,
        max_lag_minutes: u32,
    },
    TimescaleJobFailed {
        job: String,
        started_at: String,
        finished_at: String,
        sql_state: Option<String>,
        extension: String,
        native_run_id: Option<String>,
    },
    AgentJobFailed {
        job: String,
        run: String,
    },
    ThreadPoolGroupStalled {
        group: u32,
    },
    GaleraNonPrimary,
    GaleraDisconnected,
    GroupMemberUnreachable {
        member: String,
    },
    GroupMemberError {
        member: String,
    },
}

impl ProviderIncident {
    fn admission_owner(&self) -> Option<crate::EngineId> {
        match self {
            Self::MysqlDigestRegression { .. }
            | Self::ConnectionRefusals { .. }
            | Self::InnodbPurgeBacklog { .. }
            | Self::InnodbWaits { .. }
            | Self::ReplicationMemberChange { .. }
            | Self::AutoIncrementBoundary { .. }
            | Self::ThreadPoolGroupStalled { .. }
            | Self::GaleraNonPrimary
            | Self::GaleraDisconnected
            | Self::GroupMemberUnreachable { .. }
            | Self::GroupMemberError { .. } => Some(crate::engines::admission_ids::MYSQL),
            Self::PostgresCleanupHorizon { .. }
            | Self::PostgresReplicationErrors { .. }
            | Self::SequenceBoundary { .. }
            | Self::ChecksumFailure { .. }
            | Self::ArchiveFailure { .. }
            | Self::TimescaleMaterializationLate { .. }
            | Self::TimescaleJobFailed { .. } => Some(crate::engines::admission_ids::POSTGRES),
            Self::YsqlStorageWait { .. } | Self::TserverMemoryLimit { .. } | Self::YsqlTermination { .. } => {
                Some(crate::engines::admission_ids::YUGABYTE)
            }
            Self::AgentJobFailed { .. } => Some(crate::engines::admission_ids::MSSQL),
            Self::ReplicationPressure { trigger } => trigger.gauge.incident_source().admission_owner(),
            Self::Replication { .. } => None,
        }
    }

    pub(super) fn counter_interval(&self) -> Option<CounterIncidentInterval<'_>> {
        match self {
            Self::ReplicationMemberChange { interval } => Some(CounterIncidentInterval::ReplicationMember(interval)),
            Self::PostgresReplicationErrors { interval } => Some(CounterIncidentInterval::Postgres(interval)),
            Self::InnodbWaits { interval } => Some(CounterIncidentInterval::Innodb(interval)),
            Self::InnodbPurgeBacklog { crossing } => Some(CounterIncidentInterval::PurgeBacklog(crossing)),
            Self::MysqlDigestRegression { regression } => Some(CounterIncidentInterval::MysqlDigest(regression)),
            Self::ConnectionRefusals { interval } => Some(CounterIncidentInterval::ConnectionRefusals(interval)),
            _ => None,
        }
    }

    /// Match the original row at readback. Deriving a condition that depends on a complete roster
    /// or a predecessor still requires the authenticated capture or pair of captures.
    pub(super) fn matches_point(&self, source: &CollectionDescription, row: &TelemetryRecord) -> bool {
        if ProviderIncidentSource::classify(source) != Some(self.source()) {
            return false;
        }
        if let Some(interval) = self.counter_interval() {
            return interval.matches_after(source, row);
        }
        match self {
            Self::PostgresCleanupHorizon { pin } => pin.matches_record(source, row),
            Self::ReplicationPressure { trigger } => trigger.persists(source, row),
            _ => Self::from_record(self.source(), source, row).as_ref() == Some(self),
        }
    }
    pub(super) fn source(&self) -> ProviderIncidentSource {
        match self {
            Self::MysqlDigestRegression { .. } => ProviderIncidentSource::MysqlDigests,
            Self::ThreadPoolGroupStalled { .. } => ProviderIncidentSource::MariaThreadPool,
            Self::PostgresCleanupHorizon { .. } => ProviderIncidentSource::PostgresCleanup,
            Self::InnodbWaits { .. } | Self::ConnectionRefusals { .. } | Self::InnodbPurgeBacklog { .. } => {
                ProviderIncidentSource::MysqlOperational
            }
            Self::SequenceBoundary { .. } => ProviderIncidentSource::PostgresSequences,
            Self::AutoIncrementBoundary { .. } => ProviderIncidentSource::MysqlAllocators,
            Self::ChecksumFailure { .. } | Self::PostgresReplicationErrors { .. } => {
                ProviderIncidentSource::PostgresDatabase
            }
            Self::ArchiveFailure { .. } => ProviderIncidentSource::PostgresArchiver,
            Self::Replication { problem } => problem.source(),
            Self::ReplicationMemberChange { interval } => interval.source(),
            Self::ReplicationPressure { trigger } => trigger.gauge.incident_source(),
            Self::YsqlStorageWait { .. } | Self::TserverMemoryLimit { .. } | Self::YsqlTermination { .. } => {
                ProviderIncidentSource::YsqlOperational
            }
            Self::GaleraNonPrimary | Self::GaleraDisconnected => ProviderIncidentSource::GaleraComponent,
            Self::TimescaleMaterializationLate { .. } | Self::TimescaleJobFailed { .. } => {
                ProviderIncidentSource::TimescaleJobs
            }
            Self::AgentJobFailed { .. } => ProviderIncidentSource::AgentJobs,
            Self::GroupMemberError { .. } | Self::GroupMemberUnreachable { .. } => {
                ProviderIncidentSource::GroupMembership
            }
        }
    }
    pub(super) fn valid(&self) -> bool {
        match self {
            Self::MysqlDigestRegression { regression } => regression.is_valid(),
            Self::SequenceBoundary { sequence: name, remaining_steps }
            | Self::AutoIncrementBoundary { column: name, remaining_steps } => {
                valid_key(name)
                    && remaining_steps
                        .is_none_or(|steps| steps.get() <= crate::operations::LowSequenceHeadroom::FEW_STEPS_LIMIT)
            }
            Self::ChecksumFailure { at } => canonical_time(at).is_ok(),
            Self::PostgresCleanupHorizon { pin } => pin.is_valid(),
            Self::InnodbWaits { interval } => interval.increase().is_some(),
            Self::InnodbPurgeBacklog { crossing } => crossing.exceeded_limit(),
            Self::ConnectionRefusals { interval } => interval.increase().is_some(),
            Self::PostgresReplicationErrors { interval } => interval.increase().is_some(),
            Self::ArchiveFailure { at, wal } => canonical_time(at).is_ok() && valid_key(wal),
            Self::Replication { problem } => problem.valid(),
            Self::ReplicationMemberChange { interval } => interval.is_valid(),
            Self::ReplicationPressure { trigger } => trigger.is_valid(),
            Self::YsqlTermination { node, reason, ended_at } => {
                *reason != TerminationReason::Other
                    && crate::engines::ysql_node_member(node).is_some()
                    && canonical_time(ended_at).is_ok()
            }
            Self::YsqlStorageWait { request } => request.is_valid(),
            Self::TserverMemoryLimit { node } => crate::engines::ysql_node_member(node).is_some(),
            Self::ThreadPoolGroupStalled { .. } | Self::GaleraNonPrimary | Self::GaleraDisconnected => true,
            Self::TimescaleMaterializationLate { view, max_lag_minutes } => view.is_valid() && *max_lag_minutes > 0,
            Self::TimescaleJobFailed { job, started_at, finished_at, sql_state, extension, native_run_id } => {
                positive(job).is_some()
                    && ObservationBounds::new(started_at, finished_at).is_some()
                    && native_run_id.as_deref().is_none_or(|id| id.parse::<u64>().is_ok_and(|n| n.to_string() == id))
                    && valid_digest(extension)
                    && sql_state
                        .as_deref()
                        .is_none_or(|s| s.len() == 5 && s.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit()))
            }
            Self::AgentJobFailed { job, run } => {
                crate::telemetry::replication::native_guid(job) && positive(run).is_some()
            }
            Self::GroupMemberError { member } | Self::GroupMemberUnreachable { member } => valid_key(member),
        }
    }
    pub(super) fn accepts_identity(&self, identity: &NativeRecordIdentity) -> bool {
        if let Self::ReplicationPressure { trigger } = self {
            return trigger.gauge.accepts_identity(identity);
        }
        if let Self::Replication { problem } = self {
            return matches!(identity, NativeRecordIdentity::Replication { source,.. } if source==problem.native_source());
        }
        let NativeRecordIdentity::Operational { source, .. } = identity else { return false };
        source
            == match self {
                Self::MysqlDigestRegression { .. } => MYSQL_DIGEST_SOURCE,
                Self::SequenceBoundary { .. } => "pg_sequences",
                Self::AutoIncrementBoundary { .. } => "information_schema.tables",
                Self::ThreadPoolGroupStalled { .. } => MARIADB_THREAD_POOL_GROUPS,
                Self::ChecksumFailure { .. } => "pg_stat_database",
                Self::PostgresCleanupHorizon { pin } => pin.native_source(),
                Self::InnodbWaits { .. } | Self::InnodbPurgeBacklog { .. } => INNODB_METRICS,
                Self::ReplicationMemberChange { interval } => interval.native_source(),
                Self::ConnectionRefusals { .. } => "global-status",
                Self::PostgresReplicationErrors { interval } => interval.error.native_source(),
                Self::ArchiveFailure { .. } => "pg_stat_archiver",
                Self::Replication { .. } | Self::ReplicationPressure { .. } => return false,
                Self::YsqlStorageWait { .. } => YSQL_ASH_SOURCE,
                Self::YsqlTermination { .. } => YB_TERMINATED_QUERIES_SOURCE,
                Self::TserverMemoryLimit { .. } => YB_SERVERS_METRICS_SOURCE,
                Self::GaleraNonPrimary | Self::GaleraDisconnected => MARIADB_GALERA_SOURCE,
                Self::TimescaleMaterializationLate { .. } => TIMESCALE_CONTINUOUS_AGGREGATES_SOURCE,
                Self::TimescaleJobFailed { .. } => TIMESCALE_JOB_RUNS_SOURCE,
                Self::AgentJobFailed { .. } => MSSQL_AGENT_HISTORY_SOURCE,
                Self::GroupMemberError { .. } | Self::GroupMemberUnreachable { .. } => MYSQL_GROUP_MEMBERS_SOURCE,
            }
    }
    pub(super) fn from_record(
        family: ProviderIncidentSource,
        header: &CollectionDescription,
        record: &TelemetryRecord,
    ) -> Option<Self> {
        if let TelemetryRecord::Replication(row) = record {
            let problem = ReplicationIncident::from_record(family, header, row)?;
            return problem.valid().then_some(Self::Replication { problem });
        }
        let TelemetryRecord::Operational(row) = record else { return None };
        let snapshot = header.observation.snapshot()?;
        if !snapshot.accepts(record.stream(), &row.source) {
            return None;
        }
        let incident = match (family, &row.body) {
            (ProviderIncidentSource::MariaThreadPool, crate::ObservationBody::CounterSet(_)) => {
                let snapshot = header.observation.snapshot()?;
                let point = culprit_mysql_knowledge::thread_pool::read_group(snapshot.records, &snapshot.sources, row)?;
                if !point.stalled_with_waiters() {
                    return None;
                }
                Self::ThreadPoolGroupStalled { group: point.group }
            }
            (ProviderIncidentSource::TimescaleJobs, _) => match header.timescale_original()?.incident(row)? {
                SchedulerIncident::MaterializationLate { point, max_lag_minutes } => {
                    Self::TimescaleMaterializationLate { view: point.view.clone(), max_lag_minutes }
                }
                SchedulerIncident::JobFailed { run, extension, finished_at } => Self::TimescaleJobFailed {
                    job: run.job_id.clone(),
                    started_at: run.started_at.clone(),
                    finished_at: finished_at.into(),
                    sql_state: run.sql_state.clone(),
                    extension,
                    native_run_id: run.native_run_id.clone(),
                },
            },
            (ProviderIncidentSource::PostgresSequences, crate::ObservationBody::CatalogCounters(point))
                if row.source == "pg_sequences" && point.catalog.object_type == "sequence" =>
            {
                let sequence = qualified_sequence(&point.catalog.identity, &point.catalog.properties)?;
                let steps = sequences::capacity_steps(row, point, &sequence)?;
                Self::SequenceBoundary { sequence: sequence.name, remaining_steps: std::num::NonZeroU16::new(steps) }
            }
            (
                ProviderIncidentSource::PostgresDatabase | ProviderIncidentSource::PostgresArchiver,
                crate::ObservationBody::CounterSet(point),
            ) => {
                if point.key().ok()? != row.key {
                    return None;
                }
                let population = match family {
                    ProviderIncidentSource::PostgresDatabase => {
                        FailurePopulation::Database(&header.target.database()?.database)
                    }
                    _ => FailurePopulation::Archiver,
                };
                let original = OriginalCounters {
                    source: &row.source,
                    identity: &point.identity,
                    scope: point.scope,
                    properties: &point.properties,
                    observed_until: &snapshot.observed_until,
                };
                let failure = original.failure(population, |key| {
                    let counter = point.counters.iter().find(|counter| {
                        counter.key == key
                            && counter.native_name == key
                            && counter.native_object == row.source
                            && counter.scope == point.scope
                            && counter.unit == CounterUnit::Count
                            && counter.nature == CounterNature::Cumulative
                    })?;
                    Some((counter.value.integer()?, &counter.reset))
                })?;
                match failure {
                    CounterFailure::Checksum { at } => Self::ChecksumFailure { at },
                    CounterFailure::Archive { at, wal } => Self::ArchiveFailure { at, wal },
                }
            }
            (ProviderIncidentSource::YsqlOperational, _) if row.source == YSQL_ASH_SOURCE => Self::YsqlStorageWait {
                request: Box::new(YsqlStorageWaitEvidence::from_original(header, row)?.request),
            },
            (ProviderIncidentSource::YsqlOperational, crate::ObservationBody::CounterSet(point))
                if row.source == YB_SERVERS_METRICS_SOURCE && point.key().ok()? == row.key =>
            {
                let original = TrackedMemoryOriginal {
                    identity: &point.identity,
                    scope: point.scope,
                    properties: &point.properties,
                    captured_from: &snapshot.observed_from,
                    captured_until: &snapshot.observed_until,
                };
                let node = original.node_at_hard_limit(|key, name, source, scope| {
                    point
                        .counters
                        .iter()
                        .find(|counter| {
                            counter.key == key
                                && counter.native_name == name
                                && counter.native_object == source
                                && counter.nature == CounterNature::Gauge
                                && counter.unit == CounterUnit::Bytes
                                && counter.scope == scope
                        })?
                        .value
                        .integer()
                })?;
                Self::TserverMemoryLimit { node: node.into() }
            }
            (ProviderIncidentSource::YsqlOperational, body) if row.source == YB_TERMINATED_QUERIES_SOURCE => {
                let point = body.terminated_query()?;
                if point.key().ok()? != row.key
                    || !point.confirms_local_termination(
                        &header.target,
                        &header.partition,
                        &header.source,
                        &snapshot.observed_until,
                    )
                {
                    return None;
                }
                Self::YsqlTermination {
                    node: point.node.clone(),
                    reason: point.reason,
                    ended_at: point.ended_at.clone(),
                }
            }
            (ProviderIncidentSource::AgentJobs, _) => {
                let run = header.agent_original()?.failed_run(row)?;
                Self::AgentJobFailed { job: run.job.into(), run: run.run.into() }
            }
            (ProviderIncidentSource::MysqlAllocators, crate::ObservationBody::CatalogCounters(point)) => {
                let sequence = culprit_mysql_knowledge::incidents::recorded_allocator(
                    &header.target.database()?.database,
                    &row.source,
                    &point.catalog.object_type,
                    &point.catalog.identity,
                    &point.catalog.properties,
                    |field, source| {
                        point
                            .counters
                            .counters
                            .iter()
                            .find(|value| {
                                value.key == field
                                    && value.native_name == field
                                    && value.native_object == source
                                    && value.scope == point.counters.scope
                                    && value.nature == CounterNature::Gauge
                                    && value.unit == CounterUnit::Count
                            })?
                            .value
                            .integer()
                    },
                )?;
                let steps = sequences::capacity_steps(row, point, &sequence)?;
                Self::AutoIncrementBoundary { column: sequence.name, remaining_steps: std::num::NonZeroU16::new(steps) }
            }
            (ProviderIncidentSource::GaleraComponent | ProviderIncidentSource::GroupMembership, _) => {
                use culprit_mysql_knowledge::{
                    incidents::{GaleraFailure, GroupMemberFailure},
                    replication_trends::ReplicationMemberFailure,
                };
                match (family, header.replication_original()?.recorded_member(row)?.failure()?) {
                    (
                        ProviderIncidentSource::GaleraComponent,
                        ReplicationMemberFailure::Galera(GaleraFailure::NonPrimary),
                    ) => Self::GaleraNonPrimary,
                    (
                        ProviderIncidentSource::GaleraComponent,
                        ReplicationMemberFailure::Galera(GaleraFailure::Disconnected),
                    ) => Self::GaleraDisconnected,
                    (
                        ProviderIncidentSource::GroupMembership,
                        ReplicationMemberFailure::Group { member, failure: GroupMemberFailure::Error },
                    ) => Self::GroupMemberError { member: member.into() },
                    (
                        ProviderIncidentSource::GroupMembership,
                        ReplicationMemberFailure::Group { member, failure: GroupMemberFailure::Unreachable },
                    ) => Self::GroupMemberUnreachable { member: member.into() },
                    _ => return None,
                }
            }
            _ => return None,
        };
        incident.valid().then_some(incident)
    }
}

mod presentation;
pub use presentation::OriginalIncidentDetail;
