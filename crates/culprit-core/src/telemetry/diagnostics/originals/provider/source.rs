use super::*;
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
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
    pub(in crate::telemetry::diagnostics::originals) fn classify(source: &CollectionDescription) -> Option<Self> {
        let snapshot = source.observation.snapshot()?;
        let family = match &source.observation {
            SourceObservation::Snapshot(_)
                if snapshot.dataset == SnapshotDataset::Cleanup && source.source == POSTGRES_CLEANUP_SOURCE =>
            {
                Self::PostgresCleanup
            }
            SourceObservation::Snapshot(_) if snapshot.dataset == SnapshotDataset::Sequences => {
                match source.source.as_str() {
                    POSTGRES_SEQUENCES_SOURCE => Self::PostgresSequences,
                    MYSQL_TABLES_SOURCE => Self::MysqlAllocators,
                    _ => return None,
                }
            }
            SourceObservation::Snapshot(_) if snapshot.dataset == SnapshotDataset::Operational => {
                match source.source.as_str() {
                    MARIADB_THREAD_POOL_GROUPS => Self::MariaThreadPool,
                    MYSQL_GLOBAL_STATUS_SOURCE => Self::MysqlOperational,
                    POSTGRES_OPERATIONAL_STATE_SOURCE => Self::PostgresDatabase,
                    POSTGRES_INSTANCE_STATE_SOURCE => Self::PostgresArchiver,
                    name if ysql_operational_node(name).is_some() => Self::YsqlOperational,
                    _ => return None,
                }
            }
            SourceObservation::SnapshotAcquisition { snapshot, .. }
                if snapshot.dataset == SnapshotDataset::StatementCounters =>
            {
                Self::MysqlDigests
            }
            SourceObservation::SnapshotAcquisition { snapshot, .. }
                if snapshot.dataset == SnapshotDataset::Replication =>
            {
                match source.target.engine() {
                    Engine::Postgres => Self::PostgresSlots,
                    Engine::Mysql => Self::MysqlChannels,
                    _ => return None,
                }
            }
            SourceObservation::Snapshot(snapshot) if snapshot.dataset == SnapshotDataset::Replication => {
                Self::AvailabilityGroups
            }
            SourceObservation::EngineSnapshot {
                snapshot,
                scope: crate::facts::EngineFact::Postgres(crate::facts::PostgresFact::TimescaleJobsScope { metadata }),
            } if metadata.matches_source(source, snapshot) => Self::TimescaleJobs,
            SourceObservation::EngineSnapshot {
                snapshot,
                scope: crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlAgentJobsScope { metadata }),
            } if metadata.matches_source(source, snapshot) => Self::AgentJobs,
            SourceObservation::EngineSnapshot {
                scope: crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GaleraScope { .. }),
                ..
            } if galera_context(source).is_ok() => Self::GaleraComponent,
            SourceObservation::EngineSnapshot {
                scope: crate::facts::EngineFact::Mysql(crate::facts::MysqlFact::GroupReplicationScope { .. }),
                ..
            } if group_replication_context(source).is_ok() => Self::GroupMembership,
            _ => return None,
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
        let database_on_instance = |engine| database(engine) && instance.is_some_and(|member| member.engine == engine);
        let shared_instance = |engine| matches!(target, CollectionTarget::Shared(resource) if Some(resource) == instance && resource.engine == engine);
        let database_target = |engine| database(engine) && *partition == SourcePartition::Target;
        match self {
            Self::MariaThreadPool => {
                source == MARIADB_THREAD_POOL_GROUPS
                    && shared_instance(Engine::Mysql)
                    && instance
                        .is_some_and(|resource| resource.namespace == NativeIdentity::new(MARIADB_SERVER_UID_NAMESPACE))
            }
            Self::PostgresCleanup => source == POSTGRES_CLEANUP_SOURCE && database_target(Engine::Postgres),
            Self::PostgresSequences => source == POSTGRES_SEQUENCES_SOURCE && database_target(Engine::Postgres),
            Self::MysqlOperational => source == MYSQL_GLOBAL_STATUS_SOURCE && database_target(Engine::Mysql),
            Self::MysqlAllocators => source == MYSQL_TABLES_SOURCE && database_target(Engine::Mysql),
            Self::MysqlDigests => source == MYSQL_DIGEST_CAPTURE && database_on_instance(Engine::Mysql),
            Self::PostgresSlots => source == POSTGRES_REPLICATION_SOURCE && database_on_instance(Engine::Postgres),
            Self::MysqlChannels => source == MYSQL_REPLICATION_CHANNELS_SOURCE && database_on_instance(Engine::Mysql),
            Self::AvailabilityGroups => source == MSSQL_REPLICATION_STATE_SOURCE && database_on_instance(Engine::Mssql),
            Self::YsqlOperational => database_target(Engine::Yugabyte) && ysql_operational_node(source).is_some(),
            Self::PostgresArchiver => source == POSTGRES_INSTANCE_STATE_SOURCE && shared_instance(Engine::Postgres),
            Self::PostgresDatabase => source == POSTGRES_OPERATIONAL_STATE_SOURCE && database_target(Engine::Postgres),
            Self::TimescaleJobs => source == TIMESCALE_JOBS_SOURCE && database_target(Engine::Postgres),
            Self::AgentJobs => source == MSSQL_AGENT_JOBS_SOURCE && shared_instance(Engine::Mssql),
            Self::GaleraComponent => source == MARIADB_GALERA_SOURCE && shared_instance(Engine::Mysql),
            Self::GroupMembership => source == MYSQL_GROUP_REPLICATION_SOURCE && shared_instance(Engine::Mysql),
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
