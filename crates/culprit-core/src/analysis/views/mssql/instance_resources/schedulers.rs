//! Bind per-scheduler observation rows to the owner's pure scheduler interpreter.

use crate::telemetry::*;
use culprit_model::{Result, locate_error};
use culprit_model::{coverage::StateSourceCoverage, error_detail::CollectionStop};
use culprit_mssql::resources::instance::report::{SchedulerReport, schedulers as owner};

pub(super) fn explain_source(
    source: &CollectionDescription,
    coverage: &StateSourceCoverage,
    observations: &[&crate::Observation],
    read_complete: bool,
) -> Result<SchedulerReport> {
    let context = source.snapshot_read_context()?;
    let pool = mssql_pool_current_authority(source)?.filter(|authority| authority.native.is_some());
    let snapshot = source.observation.snapshot().ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    if snapshot.dataset != SnapshotDataset::Operational || !snapshot.sources.contains(coverage) {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut samples = Vec::with_capacity(observations.len());
    for row in observations {
        if !row.is_valid() || row.source != coverage.source {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let crate::ObservationBody::CounterSet(sample) = &row.body else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };
        samples.push(sample.as_ref());
    }
    owner::explain_source_samples(context, coverage, &samples, read_complete, pool)
}

#[cfg(test)]
mod tests;
