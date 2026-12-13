//! Bind per-scheduler observation rows to the owner's pure scheduler interpreter.

use culprit_mssql::resources::schedulers::{MAX_MSSQL_SCHEDULERS, scheduler_candidate};

use crate::{SnapshotDraft as Snapshot, telemetry::*};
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
    if !owner::valid_owner(&context) && pool.is_none()
        || snapshot.dataset != SnapshotDataset::Operational
        || !snapshot.sources.iter().any(|value| value == coverage)
        || coverage.source != crate::source_id::SCHEDULERS
        || coverage.records as usize > MAX_MSSQL_SCHEDULERS
        || observations.len() > coverage.records as usize
        || read_complete && observations.len() != coverage.records as usize
        || !observations.is_empty()
            && !matches!(
                coverage.state,
                culprit_model::coverage::SourceState::Collected | culprit_model::coverage::SourceState::Partial
            )
    {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let mut samples = Vec::with_capacity(observations.len());
    for row in observations {
        if !row.is_valid() || row.source != coverage.source {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        if pool.is_some_and(|authority| !pool_accepts_operational(authority, snapshot, row)) {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        let crate::ObservationBody::CounterSet(sample) = &row.body else {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        };
        samples.push(sample.as_ref());
    }
    owner::explain_source_samples(context, coverage, &samples, read_complete, pool.is_some())
}

pub(super) fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<SchedulerReport>> {
    let samples = snapshot
        .pressure
        .as_ref()
        .and_then(|pressure| pressure.native.resource_counters.as_deref())
        .unwrap_or_default()
        .iter()
        .filter(|sample| scheduler_candidate(sample))
        .collect::<Vec<_>>();
    let source = snapshot.sources.iter().find(|source| source.source == crate::source_id::SCHEDULERS);
    if samples.is_empty() && source.is_none() {
        return Ok(None);
    }
    if snapshot.server.engine != culprit_portable_roster::engine_ids::MSSQL {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    owner::explain_snapshot_samples(&samples, source).map(Some)
}

#[cfg(test)]
mod tests;
