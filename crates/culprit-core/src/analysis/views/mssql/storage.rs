//! Bind storage observations to the owner's pure storage interpreter.

use crate::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::space::allocations::AllocationEvidence;
use culprit_mssql::resources::space::report::StorageReport;
pub use culprit_mssql::resources::space::report::explain;

#[cfg(test)]
mod tempdb_log;

pub(crate) fn allocations(snapshot: &Snapshot) -> Result<Vec<AllocationEvidence<'_>>> {
    AllocationEvidence::from_read(culprit_mssql::facts::scan::storage_read(snapshot), snapshot.spaces())
}

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<StorageReport>> {
    culprit_mssql::facts::scan::storage_read(snapshot).map(explain).transpose()
}

pub fn explain_captured(read: &CapturedOperationalRead) -> Result<StorageReport> {
    if read.description.observation.snapshot().is_none_or(|header| {
        header.dataset != SnapshotDataset::Operational
            || !header.sources.iter().any(|source| StorageRead::recognizes(&source.source))
    }) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    if !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    explain(&StorageRead::from_source(&read.description, &read.observations, read.read_complete)?)
}

#[cfg(test)]
pub(crate) mod tests;
