//! Native dataset identities, source membership and stream contracts.
use culprit_model::{EngineId, Result, SharedResourceKind, locate_error};
use culprit_protocol::{CollectionStop, CollectionSubject, CollectionTarget, TelemetryStream};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Native acquisition identities, available before a provider has read its first row.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum MssqlDataset {
    Cdc,
    ChangeFeed,
    BackupHistory,
    ColumnstoreRowgroups,
    TableMemory,
    FullTextPopulations,
    NumaNodes,
    ProcessCpu,
    DatabasePerformanceCounters,
    SuspectPages,
    HyperscaleLogComponents,
    WaitCounters,
    PlanCacheSummary,
    CacheEntryMemory,
    Tuning,
    StatementGrants,
    CurrentRequestMemory,
    PageWaitTargets,
    PageWaitWriters,
    PageTaskHolders,
    TaskSpace,
    MemoryFailures,
    IndexOperations,
    MissingIndexes,
    QueryCompilation,
    CompilerAdmission,
    WorkerStarvation,
    CurrentExecutionProfile,
    CachedRuntime,
    CachedDefinitions,
}
impl MssqlDataset {
    pub fn admits_incident_original(self) -> bool {
        IncidentDataset::Native(self).incident_family(&crate::ID).is_some()
    }

    pub fn streams(self) -> &'static [TelemetryStream] {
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
}

/// A capture carries either a portable dataset tag or one of the owner's native tags.
pub enum IncidentDataset {
    Operational,
    Cleanup,
    Native(MssqlDataset),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IncidentFamily {
    WorkerQueues,
    Cleanup,
    MemoryFailures,
    TaskSpace,
}

impl IncidentDataset {
    pub fn incident_family(self, owner: &EngineId) -> Option<IncidentFamily> {
        if owner != &crate::ID {
            return None;
        }
        Some(match self {
            Self::Operational => IncidentFamily::WorkerQueues,
            Self::Cleanup => IncidentFamily::Cleanup,
            Self::Native(MssqlDataset::MemoryFailures) => IncidentFamily::MemoryFailures,
            Self::Native(MssqlDataset::TaskSpace) => IncidentFamily::TaskSpace,
            Self::Native(_) => return None,
        })
    }
}

impl MssqlDataset {
    pub fn validate_plain_subject(self, subject: &CollectionSubject) -> Result<()> {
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

    pub fn permits_plain_capture(self) -> bool {
        !matches!(self, Self::CacheEntryMemory | Self::PageWaitTargets | Self::PageWaitWriters | Self::PageTaskHolders)
    }
    pub fn permits_target(self, target: &CollectionTarget) -> bool {
        !matches!(self, Self::WaitCounters)
            || !matches!(target, CollectionTarget::Shared(pool)
                if pool.engine == crate::ID && pool.kind == SharedResourceKind::Pool)
    }

    pub fn is_commit_point(self) -> bool {
        matches!(self, Self::DatabasePerformanceCounters | Self::HyperscaleLogComponents)
    }

    pub fn is_local_catalog(self) -> bool {
        matches!(self, Self::IndexOperations | Self::MissingIndexes)
    }

    pub fn is_local_resource_measurement(self) -> bool {
        self == Self::TaskSpace
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_incident_datasets_have_one_declared_owner_and_family() {
        assert_eq!(IncidentDataset::Operational.incident_family(&crate::ID), Some(IncidentFamily::WorkerQueues));
        assert_eq!(IncidentDataset::Cleanup.incident_family(&crate::ID), Some(IncidentFamily::Cleanup));
        assert_eq!(
            IncidentDataset::Native(MssqlDataset::MemoryFailures).incident_family(&crate::ID),
            Some(IncidentFamily::MemoryFailures)
        );
        assert!(MssqlDataset::TaskSpace.admits_incident_original());
        assert!(!MssqlDataset::IndexOperations.admits_incident_original());
        assert_eq!(IncidentDataset::Operational.incident_family(&EngineId::from_static("test-extension")), None);
    }
}
