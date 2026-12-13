use super::{CollectionDescription, Result, SnapshotDataset, SourceObservation};

use crate::telemetry::NativeDataset;
use crate::telemetry::{
    cpu_profile_header_is_valid, cpu_profile_observation_fits, numa_node_header_is_valid, unscoped_operational_row_fits,
};
use culprit_mssql::dataset::DatasetRules;
use culprit_mssql::resources::numa_nodes::numa_node_candidate;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn is_cached_runtime(snapshot: SnapshotDataset) -> bool {
    snapshot == SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CachedRuntime))
}

/// Existing native SQL Server catalog profiles can retain an exact local database acquisition owner.
/// This is data-shape eligibility, not live platform, permission, role or source admission.
pub fn is_mssql_database_catalog(snapshot: SnapshotDataset) -> bool {
    matches!(
        snapshot,
        SnapshotDataset::Tables
            | SnapshotDataset::Indexes
            | SnapshotDataset::Partitions
            | SnapshotDataset::Columns
            | SnapshotDataset::Statistics
            | SnapshotDataset::ForeignKeys
            | SnapshotDataset::CheckConstraints
            | SnapshotDataset::Objects
            | SnapshotDataset::Triggers
    ) || matches!(snapshot, SnapshotDataset::Native(NativeDataset::Mssql(dataset)) if dataset.is_local_catalog())
}

pub(in crate::telemetry) fn accepts_unscoped_row(
    dataset: MssqlDataset,
    row: &crate::Observation,
    source: &CollectionDescription,
) -> Result<bool> {
    match dataset {
        MssqlDataset::ProcessCpu => Ok(cpu_profile_observation_fits(row, source)),
        MssqlDataset::NumaNodes if !matches!(&row.body, crate::ObservationBody::CounterSet(sample) if numa_node_candidate(sample)) => {
            Ok(false)
        }
        MssqlDataset::Cdc | MssqlDataset::ChangeFeed if !matches!(&row.body, crate::ObservationBody::Engine(fact) if fact.is_change_capture_sample()) => {
            Ok(false)
        }
        _ => unscoped_operational_row_fits(row, source),
    }
}

pub(in crate::telemetry) fn partition_verdict(dataset: MssqlDataset, source: &CollectionDescription) -> Option<bool> {
    match dataset {
        _ if !dataset.permits_target(&source.target) => Some(false),
        MssqlDataset::ProcessCpu => Some(cpu_profile_header_is_valid(source)),
        MssqlDataset::NumaNodes => Some(numa_node_header_is_valid(source)),
        MssqlDataset::SuspectPages | MssqlDataset::DatabasePerformanceCounters | MssqlDataset::BackupHistory => {
            Some(false)
        }
        MssqlDataset::PageWaitTargets
            if matches!(source.observation, SourceObservation::Snapshot { header: None, scope: None, .. }) =>
        {
            Some(false)
        }
        _ => None,
    }
}
