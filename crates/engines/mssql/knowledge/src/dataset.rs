//! Native dataset identities, source membership and stream contracts.
use culprit_model::{EngineId, MeasurementScope, Result, SharedResourceKind, locate_error};
use culprit_protocol::{
    CollectionStop, CollectionSubject, CollectionTarget, DatasetFields, DiagnosticInputIneligibility, SourcePartition,
    TelemetryStream,
};

use crate::resources::processor_capture::ProcessorRead;
use culprit_mssql_portable::capture::MssqlChangeCaptureFamily;

mod focus;
pub use culprit_mssql_portable::capture::MssqlDataset;
pub use focus::FocusedSelection;
/// Additional evidence a read needs when it has no native scope attached.
pub enum UnscopedRead {
    Refused,
    Processor(ProcessorRead),
    RequestMeasurement,
    NativeMeasurement,
    PlanCacheSummary,
    ChangeCapture(MssqlChangeCaptureFamily),
    Standard,
}

pub trait DatasetRules: Sized {
    fn incident_family(self) -> Option<IncidentFamily>;
    fn admits_incident_original(self) -> bool {
        self.incident_family().is_some()
    }
    fn database_analysis(self) -> Option<DatabaseAnalysis>;
    fn streams(self) -> &'static [TelemetryStream];
    fn validate_plain_subject(self, subject: &CollectionSubject) -> Result<()>;
    fn permits_plain_capture(self) -> bool;
    fn unscoped_read(self, target: &CollectionTarget, plain_snapshot: bool) -> UnscopedRead;
    fn is_commit_point(&self) -> bool;
}

impl DatasetRules for MssqlDataset {
    fn incident_family(self) -> Option<IncidentFamily> {
        IncidentFamily::for_dataset(DatasetFields::Native(self), &crate::ID)
    }

    fn database_analysis(self) -> Option<DatabaseAnalysis> {
        match self {
            Self::PlanCacheSummary => Some(DatabaseAnalysis::PlanCache),
            Self::WaitCounters => Some(DatabaseAnalysis::Waits),
            Self::BackupHistory => Some(DatabaseAnalysis::LastFullBackup),
            _ => None,
        }
    }

    fn streams(self) -> &'static [TelemetryStream] {
        match self {
            Self::WaitCounters => &[TelemetryStream::WaitCounterSamples],
            Self::Tuning => &[TelemetryStream::TuningObservations],
            Self::CachedDefinitions => &[TelemetryStream::ObjectDefinitions],
            Self::Cdc
            | Self::ChangeFeed
            | Self::BackupHistory
            | Self::ColumnstoreRowgroups
            | Self::TableMemory
            | Self::FullTextPopulations
            | Self::NumaNodes
            | Self::ProcessCpu
            | Self::DatabasePerformanceCounters
            | Self::SuspectPages
            | Self::HyperscaleLogComponents
            | Self::PlanCacheSummary
            | Self::CacheEntryMemory
            | Self::StatementGrants
            | Self::CurrentRequestMemory
            | Self::PageWaitTargets
            | Self::PageWaitWriters
            | Self::PageTaskHolders
            | Self::TaskSpace
            | Self::MemoryFailures
            | Self::IndexOperations
            | Self::MissingIndexes
            | Self::QueryCompilation
            | Self::CompilerAdmission
            | Self::WorkerStarvation
            | Self::CurrentExecutionProfile
            | Self::CachedRuntime => &[TelemetryStream::OperationalSamples],
        }
    }

    fn validate_plain_subject(self, subject: &CollectionSubject) -> Result<()> {
        match self {
            Self::ProcessCpu
                if !matches!(subject, CollectionSubject::Shared { resource }
                if resource.engine == crate::ID && resource.kind == SharedResourceKind::Instance) =>
            {
                Err(locate_error!(CollectionStop::InvalidPage.error()))
            }
            Self::HyperscaleLogComponents => {
                subject.require_database()?;
                Ok(())
            }
            Self::CacheEntryMemory
            | Self::ColumnstoreRowgroups
            | Self::TableMemory
            | Self::FullTextPopulations
            | Self::PageWaitWriters
            | Self::PageTaskHolders => Err(locate_error!(CollectionStop::InvalidPage.error())),
            _ => Ok(()),
        }
    }

    fn permits_plain_capture(self) -> bool {
        !matches!(self, Self::CacheEntryMemory | Self::PageWaitTargets | Self::PageWaitWriters | Self::PageTaskHolders)
    }
    fn unscoped_read(self, target: &CollectionTarget, plain_snapshot: bool) -> UnscopedRead {
        match self {
            Self::WaitCounters
                if matches!(target, CollectionTarget::Shared(pool)
                if pool.engine == crate::ID && pool.kind == SharedResourceKind::Pool) =>
            {
                UnscopedRead::Refused
            }
            Self::CurrentRequestMemory | Self::TaskSpace => UnscopedRead::RequestMeasurement,
            Self::HyperscaleLogComponents
            | Self::QueryCompilation
            | Self::IndexOperations
            | Self::MissingIndexes
            | Self::MemoryFailures => UnscopedRead::NativeMeasurement,
            Self::PlanCacheSummary => UnscopedRead::PlanCacheSummary,
            Self::ProcessCpu => UnscopedRead::Processor(ProcessorRead::ProcessCpu),
            Self::NumaNodes => UnscopedRead::Processor(ProcessorRead::NumaNodes),
            Self::Cdc => UnscopedRead::ChangeCapture(MssqlChangeCaptureFamily::Cdc),
            Self::ChangeFeed => UnscopedRead::ChangeCapture(MssqlChangeCaptureFamily::ChangeFeed),
            Self::SuspectPages | Self::DatabasePerformanceCounters | Self::BackupHistory => UnscopedRead::Refused,
            Self::PageWaitTargets
            | Self::PageTaskHolders
            | Self::PageWaitWriters
            | Self::ColumnstoreRowgroups
            | Self::TableMemory
            | Self::FullTextPopulations
            | Self::CacheEntryMemory
            | Self::CompilerAdmission
            | Self::WorkerStarvation
            | Self::CurrentExecutionProfile
                if plain_snapshot =>
            {
                UnscopedRead::Refused
            }
            _ => UnscopedRead::Standard,
        }
    }

    fn is_commit_point(&self) -> bool {
        matches!(self, Self::DatabasePerformanceCounters | Self::HyperscaleLogComponents)
    }
}

/// Which local readings may retain a database owner. The reader still has to verify its partition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalResourceRead {
    Catalog,
    Measurement,
}

impl LocalResourceRead {
    pub fn for_dataset(dataset: DatasetFields<MssqlDataset>) -> Option<Self> {
        match dataset {
            DatasetFields::Tables
            | DatasetFields::Indexes
            | DatasetFields::Partitions
            | DatasetFields::Columns
            | DatasetFields::Statistics
            | DatasetFields::ForeignKeys
            | DatasetFields::CheckConstraints
            | DatasetFields::Objects
            | DatasetFields::Triggers
            | DatasetFields::Native(MssqlDataset::IndexOperations | MssqlDataset::MissingIndexes) => {
                Some(Self::Catalog)
            }
            DatasetFields::Cleanup | DatasetFields::Native(MssqlDataset::TaskSpace) => Some(Self::Measurement),
            _ => None,
        }
    }

    pub fn accepts_partition(self, target: &CollectionTarget, partition: &SourcePartition) -> bool {
        target.database().is_some()
            && matches!(partition, SourcePartition::InstanceLocal { member: Some(_), epoch: Some(_) })
            && partition.is_qualified()
            && (self == Self::Measurement || crate::read_sources::owns_local_catalog_partition(target, partition))
    }
}

/// Native inputs that can independently populate a retained database assessment.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatabaseAnalysis {
    PlanCache,
    Waits,
    LastFullBackup,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentFamily {
    WorkerQueues,
    Cleanup,
    MemoryFailures,
    TaskSpace,
}

impl IncidentFamily {
    pub fn for_dataset(dataset: DatasetFields<MssqlDataset>, owner: &EngineId) -> Option<Self> {
        if owner != &crate::ID {
            return None;
        }
        Some(match dataset {
            DatasetFields::Operational => Self::WorkerQueues,
            DatasetFields::Cleanup => Self::Cleanup,
            DatasetFields::Native(MssqlDataset::MemoryFailures) => Self::MemoryFailures,
            DatasetFields::Native(MssqlDataset::TaskSpace) => Self::TaskSpace,
            _ => return None,
        })
    }

    /// The route to a database does not make server-wide worker counts database-local.
    /// Each selected member needs its own native process epoch, even for a single point.
    pub fn qualify(
        self,
        target: &CollectionTarget,
        partition: &SourcePartition,
    ) -> std::result::Result<MeasurementScope, DiagnosticInputIneligibility> {
        use DiagnosticInputIneligibility as Issue;
        if target.engine() != crate::ID {
            return Err(Issue::UnsupportedSource);
        }
        let measurement = match (self, target) {
            (Self::MemoryFailures, CollectionTarget::Shared(_))
            | (Self::WorkerQueues, CollectionTarget::Database(_) | CollectionTarget::Shared(_)) => {
                MeasurementScope::Server
            }
            (Self::Cleanup | Self::TaskSpace, CollectionTarget::Database(_)) => MeasurementScope::Database,
            (Self::MemoryFailures, _) => return Err(Issue::SharedOwnershipUnavailable),
            _ => return Err(Issue::DatabaseReadOwnerUnavailable),
        };
        partition.diagnostic_member(target, |kind| match kind {
            SharedResourceKind::Instance => true,
            SharedResourceKind::Node if self == Self::WorkerQueues => true,
            SharedResourceKind::Node if self == Self::Cleanup => {
                crate::replica::hyperscale_id(target, partition).is_some()
            }
            _ => false,
        })?;
        Ok(measurement)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retained_assessment_uses_only_database_analysis_inputs() {
        assert_eq!(MssqlDataset::PlanCacheSummary.database_analysis(), Some(DatabaseAnalysis::PlanCache));
        assert_eq!(MssqlDataset::WaitCounters.database_analysis(), Some(DatabaseAnalysis::Waits));
        assert_eq!(MssqlDataset::BackupHistory.database_analysis(), Some(DatabaseAnalysis::LastFullBackup));
        assert_eq!(MssqlDataset::TaskSpace.database_analysis(), None);
        assert_eq!(MssqlDataset::MemoryFailures.database_analysis(), None);
        assert_eq!(MssqlDataset::CachedDefinitions.database_analysis(), None);
    }

    #[test]
    fn original_incident_datasets_have_one_declared_owner_and_family() {
        assert_eq!(
            IncidentFamily::for_dataset(DatasetFields::Operational, &crate::ID),
            Some(IncidentFamily::WorkerQueues)
        );
        assert_eq!(IncidentFamily::for_dataset(DatasetFields::Cleanup, &crate::ID), Some(IncidentFamily::Cleanup));
        assert_eq!(
            IncidentFamily::for_dataset(DatasetFields::Native(MssqlDataset::MemoryFailures), &crate::ID),
            Some(IncidentFamily::MemoryFailures)
        );
        assert!(MssqlDataset::TaskSpace.admits_incident_original());
        assert!(!MssqlDataset::IndexOperations.admits_incident_original());
        assert_eq!(IncidentFamily::for_dataset(DatasetFields::StatementCounters, &crate::ID), None);
        assert_eq!(
            IncidentFamily::for_dataset(DatasetFields::Operational, &EngineId::from_static("test-extension")),
            None
        );
    }
}
