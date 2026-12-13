//! The closed snapshot union selects possible readers. Their owners qualify the
//! original source, route, partition and measurement on capture and on replay.
use super::{CollectionDescription, Deserialize, MeasurementScope, Serialize, TS};
use crate::telemetry::{DiagnosticScope, SnapshotCaptureHeader, SnapshotDataset, SourceObservation};
use culprit_mysql_knowledge::incidents::IncidentFamily as MysqlIncident;
use culprit_postgres_knowledge::paged_capture::PageRead;
use culprit_protocol::{CollectionTarget, SourcePartition};

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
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
    pub(super) fn admission_owner(&self) -> Option<culprit_model::EngineId> {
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

    pub(in crate::telemetry::diagnostics::originals) fn classify(
        source: &CollectionDescription,
    ) -> Option<(Self, MeasurementScope)> {
        let snapshot = source.observation.snapshot()?;
        let candidates: &[Self] = match &source.observation {
            SourceObservation::Snapshot { header: None, scope: None, .. } => match snapshot.dataset {
                SnapshotDataset::Cleanup => &[Self::PostgresCleanup],
                SnapshotDataset::Sequences => &[Self::PostgresSequences, Self::MysqlAllocators],
                SnapshotDataset::Operational => &[
                    Self::MariaThreadPool,
                    Self::MysqlOperational,
                    Self::PostgresDatabase,
                    Self::PostgresArchiver,
                    Self::YsqlOperational,
                ],
                SnapshotDataset::Replication => &[Self::AvailabilityGroups],
                _ => return None,
            },
            SourceObservation::Snapshot {
                header: Some(SnapshotCaptureHeader::Acquisition { .. }),
                scope: None,
                ..
            } => match snapshot.dataset {
                SnapshotDataset::StatementCounters => &[Self::MysqlDigests],
                SnapshotDataset::Replication => &[Self::PostgresSlots, Self::MysqlChannels],
                _ => return None,
            },
            _ if source.timescale_original().is_some() => &[Self::TimescaleJobs],
            _ if source.agent_original().is_some_and(|agent| agent.accepts_source()) => &[Self::AgentJobs],
            _ => match source.replication_original()?.scope {
                culprit_mysql_knowledge::replication_trends::ReplicationCaptureScope::Galera(..) => {
                    &[Self::GaleraComponent]
                }
                culprit_mysql_knowledge::replication_trends::ReplicationCaptureScope::Group(_) => {
                    &[Self::GroupMembership]
                }
            },
        };
        let mut admitted = candidates.iter().filter_map(|&candidate| {
            let measurement = candidate.measurement(&source.target, &source.partition, &source.source)?;
            Some((candidate, measurement))
        });
        let input = admitted.next()?;
        (admitted.next().is_none() && snapshot.is_valid() && source.partition_is_consistent()).then_some(input)
    }

    fn measurement(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
        source: &str,
    ) -> Option<MeasurementScope> {
        let mysql = |family: MysqlIncident| family.measurement(target, partition, source);
        let postgres = |read: PageRead| read.incident_measurement(target, partition, source);
        match self {
            Self::PostgresDatabase => postgres(PageRead::Operational),
            Self::PostgresSequences => postgres(PageRead::Sequences),
            Self::PostgresCleanup => postgres(PageRead::Cleanup),
            Self::PostgresArchiver => postgres(PageRead::InstanceOperational),
            Self::PostgresSlots => postgres(PageRead::Replication),
            Self::TimescaleJobs => {
                culprit_postgres_knowledge::incident_history::timescale_measurement(target, partition, source)
            }
            Self::MysqlAllocators => mysql(MysqlIncident::Allocators),
            Self::MysqlChannels => mysql(MysqlIncident::Channels),
            Self::MysqlDigests => mysql(MysqlIncident::Digests),
            Self::MysqlOperational => mysql(MysqlIncident::GlobalStatus),
            Self::MariaThreadPool => mysql(MysqlIncident::ThreadPool),
            Self::GaleraComponent => mysql(MysqlIncident::Galera),
            Self::GroupMembership => mysql(MysqlIncident::Group),
            Self::AvailabilityGroups => culprit_mssql::replication::incident_measurement(target, partition, source),
            Self::AgentJobs => culprit_mssql::agent_jobs::incidents::measurement(target, partition, source),
            Self::YsqlOperational => {
                culprit_yugabyte_knowledge::evidence::incidents::incident_measurement(target, partition, source)
            }
        }
    }

    pub(in crate::telemetry::diagnostics::originals) fn fits_scope(self, scope: &DiagnosticScope) -> bool {
        self.measurement(&scope.target, &scope.partition, &scope.source) == Some(scope.measurement_scope)
    }
}
