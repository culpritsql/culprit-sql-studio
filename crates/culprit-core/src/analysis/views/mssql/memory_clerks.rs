//! Bind original memory-clerk observations to the owner's pure memory-clerk interpretation.
use crate::{SnapshotDraft as Snapshot, telemetry::CapturedOperationalRead};
use culprit_model::{GenericSection, Result, coverage::StateSourceCoverage, locate_error};
use culprit_mssql::resources::memory_clerks::owns_population;
use culprit_mssql::resources::memory_clerks::report::{self as owner, explain_snapshot_samples};
use culprit_mssql_portable::capture::LabelledSection;

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<GenericSection>> {
    let samples = crate::facts::mssql::memory_clerk_samples(snapshot).collect::<Vec<_>>();
    if let Some(captured) = crate::facts::mssql::memory_clerks(snapshot) {
        if !samples.is_empty() {
            return Err(locate_error!(owner::invalid()));
        }
        return super::labelled::explain_captured(LabelledSection::MemoryClerks, captured).map(Some);
    }
    let source = snapshot.sources.iter().find(|source| source.source == crate::source_id::MEMORY_CLERKS);
    if samples.is_empty() && source.is_none() {
        return Ok(None);
    }
    let origin = snapshot.section_origin()?;
    explain_snapshot_samples(&samples, source, origin).map(Some)
}

/// Only the authenticated operational source can name the memory-clerk population.
pub fn captured_coverage(read: &CapturedOperationalRead) -> Result<&StateSourceCoverage> {
    let pool = crate::telemetry::mssql_pool_current_authority(&read.description)?;
    if !read.is_valid() || !owns_population(&read.description.target, pool) {
        return Err(locate_error!(culprit_protocol::CollectionStop::InvalidPage.error()));
    }
    read.source_coverage(crate::source_id::MEMORY_CLERKS)
        .ok_or_else(|| locate_error!(culprit_protocol::CollectionStop::InvalidPage.error()))
}

#[cfg(test)]
mod tests;
