use super::{
    CollectionDescription, Deserialize, EngineId, MARIADB_THREAD_POOL_GROUPS, MeasurementScope, Serialize, TS, mssql,
    postgres,
};
use crate::telemetry::diagnostics::originals;
use crate::telemetry::{
    DiagnosticScope, MSSQL_REPLICATION_STATE_SOURCE, POSTGRES_CLEANUP_SOURCE, POSTGRES_INSTANCE_STATE_SOURCE,
    POSTGRES_OPERATIONAL_STATE_SOURCE, POSTGRES_SEQUENCES_SOURCE, SnapshotCaptureHeader, SnapshotDataset,
    SourceObservation, TIMESCALE_JOBS_SOURCE, diagnostics, ysql_operational_node,
};
use crate::telemetry::{MSSQL_AGENT_JOBS_SOURCE, POSTGRES_REPLICATION_SOURCE};
use culprit_model::SharedResourceKind;
use culprit_mysql_knowledge::incidents::IncidentFamily as MysqlIncidentFamily;
use culprit_protocol::{CollectionTarget, SourcePartition};
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(owner = Self::admission_owner)]
pub enum ProviderIncidentSource {
    PostgresDatabase,
    PostgresSequences,
    PostgresCleanup,
    MysqlAllocators,
    PostgresArchiver,
    PostgresSlots,
    MysqlChannels,
    MysqlDigests,
    MysqlOperational,
    MariaThreadPool,
    AvailabilityGroups,
    YsqlOperational,
    GaleraComponent,
    GroupMembership,
    AgentJobs,
    TimescaleJobs,
}
impl ProviderIncidentSource {
    pub(super) fn admission_owner(&self) -> Option<crate::EngineId> {
        match self {
            Self::PostgresDatabase
            | Self::PostgresSequences
            | Self::PostgresCleanup
            | Self::PostgresArchiver
            | Self::PostgresSlots
            | Self::TimescaleJobs => Some(crate::engines::admission_ids::POSTGRES),
            Self::MysqlAllocators
            | Self::MysqlChannels
            | Self::MysqlDigests
            | Self::MysqlOperational
            | Self::MariaThreadPool
            | Self::GaleraComponent
            | Self::GroupMembership => Some(crate::engines::admission_ids::MYSQL),
            Self::AvailabilityGroups | Self::AgentJobs => Some(crate::engines::admission_ids::MSSQL),
            Self::YsqlOperational => Some(crate::engines::admission_ids::YUGABYTE),
        }
    }

    pub(in crate::telemetry::diagnostics::originals) fn classify(source: &CollectionDescription) -> Option<Self> {
        let snapshot = source.observation.snapshot()?;
        let family = match &source.observation {
            SourceObservation::Snapshot { header: None, scope: None, .. }
                if snapshot.dataset == SnapshotDataset::Cleanup && source.source == POSTGRES_CLEANUP_SOURCE =>
            {
                Self::PostgresCleanup
            }
            SourceObservation::Snapshot { header: None, scope: None, .. }
                if snapshot.dataset == SnapshotDataset::Sequences =>
            {
                match source.source.as_str() {
                    POSTGRES_SEQUENCES_SOURCE => Self::PostgresSequences,
                    MYSQL_TABLES_SOURCE => Self::MysqlAllocators,
                    _ => return None,
                }
            }
            SourceObservation::Snapshot { header: None, scope: None, .. }
                if snapshot.dataset == SnapshotDataset::Operational =>
            {
                match source.source.as_str() {
                    MARIADB_THREAD_POOL_GROUPS => Self::MariaThreadPool,
                    MYSQL_GLOBAL_STATUS_SOURCE => Self::MysqlOperational,
                    POSTGRES_OPERATIONAL_STATE_SOURCE => Self::PostgresDatabase,
                    POSTGRES_INSTANCE_STATE_SOURCE => Self::PostgresArchiver,
                    name if ysql_operational_node(name).is_some() => Self::YsqlOperational,
                    _ => return None,
                }
            }
            SourceObservation::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::Acquisition { .. }),
                scope: None,
            } if snapshot.dataset == SnapshotDataset::StatementCounters => Self::MysqlDigests,
            SourceObservation::Snapshot {
                snapshot,
                header: Some(SnapshotCaptureHeader::Acquisition { .. }),
                scope: None,
            } if snapshot.dataset == SnapshotDataset::Replication => {
                if source.target.engine() == super::postgres::ENGINE {
                    Self::PostgresSlots
                } else if culprit_mysql_knowledge::replication_trends::owns_channel_capture(
                    &source.target.engine(),
                    &source.source,
                ) {
                    Self::MysqlChannels
                } else {
                    return None;
                }
            }
            SourceObservation::Snapshot { snapshot, header: None, scope: None }
                if snapshot.dataset == SnapshotDataset::Replication =>
            {
                Self::AvailabilityGroups
            }
            _ if source.timescale_original().is_some() => Self::TimescaleJobs,
            _ if source.agent_original().is_some_and(|agent| agent.accepts_source()) => Self::AgentJobs,
            _ => match source.replication_original()?.scope {
                culprit_mysql_knowledge::replication_trends::ReplicationCaptureScope::Galera(..) => {
                    Self::GaleraComponent
                }
                culprit_mysql_knowledge::replication_trends::ReplicationCaptureScope::Group(_) => Self::GroupMembership,
            },
        };
        (family.accepts(&source.target, &source.partition, &source.source)
            && snapshot.is_valid()
            && source.partition_is_consistent())
        .then_some(family)
    }
    fn accepts(self, target: &CollectionTarget, partition: &SourcePartition, source: &str) -> bool {
        let database = |engine| target.database().is_some() && target.engine() == engine;
        let instance = match partition {
            SourcePartition::InstanceLocal { member: Some(member), epoch: Some(_) }
                if member.kind == SharedResourceKind::Instance =>
            {
                Some(member)
            }
            _ => None,
        };
        let database_on_instance = |engine: crate::EngineId| {
            database(engine.clone()) && instance.is_some_and(|member| member.engine == engine)
        };
        let shared_instance = |engine| matches!(target, CollectionTarget::Shared(resource) if Some(resource) == instance && resource.engine == engine);
        let database_target = |engine| database(engine) && *partition == SourcePartition::Target;
        match self {
            Self::MariaThreadPool => MysqlIncidentFamily::ThreadPool.accepts(target, partition, source),
            Self::PostgresCleanup => source == POSTGRES_CLEANUP_SOURCE && database_target(super::postgres::ENGINE),
            Self::PostgresSequences => source == POSTGRES_SEQUENCES_SOURCE && database_target(super::postgres::ENGINE),
            Self::MysqlOperational => MysqlIncidentFamily::GlobalStatus.accepts(target, partition, source),
            Self::MysqlAllocators => MysqlIncidentFamily::Allocators.accepts(target, partition, source),
            Self::MysqlDigests => MysqlIncidentFamily::Digests.accepts(target, partition, source),
            Self::PostgresSlots => {
                source == POSTGRES_REPLICATION_SOURCE && database_on_instance(super::postgres::ENGINE)
            }
            Self::MysqlChannels => MysqlIncidentFamily::Channels.accepts(target, partition, source),
            Self::AvailabilityGroups => {
                source == MSSQL_REPLICATION_STATE_SOURCE && database_on_instance(super::mssql::ENGINE)
            }
            Self::YsqlOperational => {
                culprit_yugabyte_knowledge::evidence::incidents::owns_operational_source(target, partition, source)
            }
            Self::PostgresArchiver => {
                source == POSTGRES_INSTANCE_STATE_SOURCE && shared_instance(super::postgres::ENGINE)
            }
            Self::PostgresDatabase => {
                source == POSTGRES_OPERATIONAL_STATE_SOURCE && database_target(super::postgres::ENGINE)
            }
            Self::TimescaleJobs => source == TIMESCALE_JOBS_SOURCE && database_target(super::postgres::ENGINE),
            Self::AgentJobs => source == MSSQL_AGENT_JOBS_SOURCE && shared_instance(super::mssql::ENGINE),
            Self::GaleraComponent => MysqlIncidentFamily::Galera.accepts(target, partition, source),
            Self::GroupMembership => MysqlIncidentFamily::Group.accepts(target, partition, source),
        }
    }
    pub(in crate::telemetry::diagnostics::originals) fn measurement(self) -> MeasurementScope {
        match self {
            Self::YsqlOperational => MeasurementScope::Node,
            Self::TimescaleJobs
            | Self::PostgresCleanup
            | Self::PostgresDatabase
            | Self::MysqlDigests
            | Self::MysqlAllocators
            | Self::PostgresSequences => MeasurementScope::Database,
            Self::AvailabilityGroups => MeasurementScope::Database,
            Self::PostgresSlots | Self::MysqlChannels | Self::AgentJobs | Self::PostgresArchiver => {
                MeasurementScope::Server
            }
            Self::MariaThreadPool | Self::MysqlOperational | Self::GaleraComponent | Self::GroupMembership => {
                MeasurementScope::Server
            }
        }
    }
    pub(in crate::telemetry::diagnostics::originals) fn fits_scope(self, scope: &DiagnosticScope) -> bool {
        self.measurement() == scope.measurement_scope && self.accepts(&scope.target, &scope.partition, &scope.source)
    }
}
