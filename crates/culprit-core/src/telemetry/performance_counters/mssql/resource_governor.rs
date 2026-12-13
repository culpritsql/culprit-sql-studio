//! Native named counter instances are current Resource Governor context, never database/query ownership.

use crate::telemetry::{CollectionDescription, SnapshotDataset, mssql_pool_current_authority};
use culprit_model::native_counters::NativeCounterSet;
use culprit_mssql::resources::performance::MssqlResourceGovernorCounterSet;
pub fn resource_governor_fits_source(sample: &NativeCounterSet, source: &CollectionDescription) -> bool {
    if !source.observation.snapshot().is_some_and(|snapshot| snapshot.dataset == SnapshotDataset::Operational) {
        return false;
    }
    if MssqlResourceGovernorCounterSet::claims_pool(sample) {
        return mssql_pool_current_authority(source)
            .is_ok_and(|authority| authority.is_some_and(|authority| authority.accepts_governor_sample(sample)));
    }
    source.snapshot_read_context().is_ok_and(|context| MssqlResourceGovernorCounterSet::fits_context(sample, &context))
}

#[cfg(test)]
mod tests;
