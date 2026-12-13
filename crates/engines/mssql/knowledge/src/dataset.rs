//! Native dataset identities, source membership and stream contracts.
use culprit_model::{EngineId, MeasurementScope, Result, SharedResourceKind, locate_error};
use culprit_protocol::{
    CollectionStop, CollectionSubject, CollectionTarget, DatasetFields, DiagnosticInputIneligibility, SourcePartition,
    TelemetryStream,
};

pub use culprit_mssql_portable::capture::MssqlDataset;
pub trait DatasetRules: Sized {
    fn admits_incident_original(self) -> bool;
    fn streams(self) -> &'static [TelemetryStream];
    fn validate_plain_subject(self, subject: &CollectionSubject) -> Result<()>;
    fn permits_plain_capture(self) -> bool;
    fn permits_target(self, target: &CollectionTarget) -> bool;
    fn is_commit_point(&self) -> bool;
    fn is_local_catalog(&self) -> bool;
    fn is_local_resource_measurement(&self) -> bool;
}

impl DatasetRules for MssqlDataset {
    fn admits_incident_original(self) -> bool {
        IncidentFamily::for_dataset(DatasetFields::Native(self), &crate::ID).is_some()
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
    fn permits_target(self, target: &CollectionTarget) -> bool {
        !matches!(self, Self::WaitCounters)
            || !matches!(target, CollectionTarget::Shared(pool)
                if pool.engine == crate::ID && pool.kind == SharedResourceKind::Pool)
    }

    fn is_commit_point(&self) -> bool {
        matches!(self, Self::DatabasePerformanceCounters | Self::HyperscaleLogComponents)
    }

    fn is_local_catalog(&self) -> bool {
        matches!(self, Self::IndexOperations | Self::MissingIndexes)
    }

    fn is_local_resource_measurement(&self) -> bool {
        *self == Self::TaskSpace
    }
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
        partition.diagnostic_member(target, |kind| {
            kind == SharedResourceKind::Instance || self == Self::WorkerQueues && kind == SharedResourceKind::Node
        })?;
        Ok(measurement)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
