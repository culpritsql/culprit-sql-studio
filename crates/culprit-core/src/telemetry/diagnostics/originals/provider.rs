//! Positive provider verdicts from a sealed source. Classification never opens a connection.
mod cleanup;
mod postgres;
mod recovery;
mod replication;
mod sequences;
mod ysql;
use super::*;
use crate::{Engine, MeasurementScope, TerminationReason};
pub use cleanup::*;
pub use replication::{MysqlPurgedGtids, ReplicationIncident};
mod verdict;
pub use verdict::OriginalObservationVerdict;

mod source;
pub use source::ProviderIncidentSource;
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[ts(export)]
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
    },
    AutoIncrementBoundary {
        column: String,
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
            Self::SequenceBoundary { sequence } => valid_key(sequence),
            Self::AutoIncrementBoundary { column } => valid_key(column),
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
                Self::InnodbWaits { .. } | Self::InnodbPurgeBacklog { .. } => INNODB_METRICS_SOURCE,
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
        if !header.observation.snapshot()?.accepts(record.stream(), &row.source) {
            return None;
        }
        let incident = match (family, &row.body) {
            (ProviderIncidentSource::MariaThreadPool, crate::ObservationBody::CounterSet(_)) => {
                let point = MariadbThreadGroup::from_observation(header, row)?;
                if !point.stalled || point.queued == 0 {
                    return None;
                }
                Self::ThreadPoolGroupStalled { group: point.group }
            }
            (
                ProviderIncidentSource::PostgresSequences | ProviderIncidentSource::MysqlAllocators,
                crate::ObservationBody::CatalogCounters(point),
            ) => sequences::boundary(family, header, row, point)?,
            (
                ProviderIncidentSource::PostgresDatabase | ProviderIncidentSource::PostgresArchiver,
                crate::ObservationBody::CounterSet(point),
            ) => Self::postgres_event(family, header, row, point)?,
            (
                ProviderIncidentSource::TimescaleJobs,
                crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::TimescaleContinuousAggregate(_),
                )),
            ) => {
                let point = TimescaleContinuousAggregate::from_freshness_record(header, row)?;
                if !point.behind_objective()? {
                    return None;
                }
                Self::TimescaleMaterializationLate {
                    view: point.view.clone(),
                    max_lag_minutes: point.objective()?.max_lag_minutes,
                }
            }
            (
                ProviderIncidentSource::TimescaleJobs,
                crate::ObservationBody::Engine(crate::facts::EngineFact::Postgres(
                    crate::facts::PostgresFact::TimescaleJobRun(run),
                )),
            ) => {
                let SourceObservation::EngineSnapshot {
                    snapshot,
                    scope:
                        crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::TimescaleJobsScope { metadata }),
                } = &header.observation
                else {
                    return None;
                };
                if !metadata.accepts(snapshot, row)
                    || row.key != run.key().ok()?
                    || run.succeeded != Some(false)
                    || ObservationBounds::new(run.finished_at.as_deref()?, &run.observed_at).is_none()
                {
                    return None;
                }
                Self::TimescaleJobFailed {
                    job: run.job_id.clone(),
                    started_at: run.started_at.clone(),
                    finished_at: run.finished_at.clone()?,
                    sql_state: run.sql_state.clone(),
                    native_run_id: run.native_run_id.clone(),
                    extension: metadata.extension.as_ref()?.key().ok()?,
                }
            }
            (
                ProviderIncidentSource::AgentJobs,
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlAgentHistory(run),
                )),
            ) => {
                let SourceObservation::EngineSnapshot {
                    snapshot,
                    scope: crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJobsScope { metadata }),
                } = &header.observation
                else {
                    return None;
                };
                if !metadata.accepts(snapshot, row)
                    || row.key != run.key().ok()?
                    || run.step_id != "0"
                    || run.run_status != 0
                {
                    return None;
                }
                Self::AgentJobFailed { job: run.job_id.clone(), run: run.instance_id.clone() }
            }
            (ProviderIncidentSource::YsqlOperational, _) if row.source == YSQL_ASH_SOURCE => Self::YsqlStorageWait {
                request: Box::new(YsqlStorageWaitEvidence::from_original(header, row)?.request),
            },
            (ProviderIncidentSource::YsqlOperational, crate::ObservationBody::CounterSet(point))
                if row.source == YB_SERVERS_METRICS_SOURCE && point.key().ok()? == row.key =>
            {
                Self::tracked_memory_limit(header, point)?
            }
            (
                ProviderIncidentSource::YsqlOperational,
                crate::ObservationBody::Engine(crate::facts::EngineFact::Yugabyte(
                    crate::facts::YugabyteFact::Termination(point),
                )),
            ) if row.source == YB_TERMINATED_QUERIES_SOURCE && point.key().ok()? == row.key => {
                Self::termination(header, point)?
            }
            (
                ProviderIncidentSource::GaleraComponent,
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                    crate::facts::MysqlFact::MariadbGalera(point),
                )),
            ) if row.source == point.source() && row.key == point.key().ok()? && point.fits_source(header) => {
                let status = point.component_status.as_deref()?;
                if status.eq_ignore_ascii_case("non-primary") {
                    Self::GaleraNonPrimary
                } else if status.eq_ignore_ascii_case("disconnected") && point.connected == Some(false) {
                    Self::GaleraDisconnected
                } else {
                    return None;
                }
            }
            (
                ProviderIncidentSource::GroupMembership,
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mysql(
                    crate::facts::MysqlFact::MysqlGroupReplication(point),
                )),
            ) if row.source == point.source() && row.key == point.key().ok()? && point.fits_source(header) => {
                let MysqlGroupReplicationPoint::Member(member) = point.as_ref() else { return None };
                match member.state.as_str() {
                    "ERROR" => Self::GroupMemberError { member: member.member_id.clone() },
                    "UNREACHABLE" => Self::GroupMemberUnreachable { member: member.member_id.clone() },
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
