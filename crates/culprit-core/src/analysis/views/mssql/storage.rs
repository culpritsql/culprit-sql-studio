//! Bind storage observations to the owner's pure storage interpreter.

use crate::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::space::allocations::AllocationEvidence;
use culprit_mssql::resources::space::report as owner;
use culprit_mssql::resources::space::report::StorageReport;

#[cfg(test)]
mod tempdb_log;

pub(crate) fn allocations(snapshot: &Snapshot) -> Result<Vec<AllocationEvidence<'_>>> {
    AllocationEvidence::from_read(crate::facts::mssql::storage_read(snapshot), snapshot.spaces())
}

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<StorageReport>> {
    crate::facts::mssql::storage_read(snapshot).map(explain).transpose()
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
    explain(&StorageRead::from_borrowed(&read.description, &read.observations, read.read_complete)?)
}

pub fn explain(read: &StorageRead) -> Result<StorageReport> {
    if !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let rows = read
        .observations
        .iter()
        .map(culprit_mssql::resources::space::read::StorageEvidence::storage_row)
        .collect::<Option<Vec<_>>>()
        .ok_or_else(|| locate_error!(CollectionStop::InvalidPage.error()))?;
    let file_summary = crate::analysis::views::mssql::file_summary::explain(read);
    owner::render(read.target.clone(), read.context.clone(), &read.sources, &rows, read.read_complete, file_summary)
}

#[cfg(test)]
pub(crate) mod tests;
