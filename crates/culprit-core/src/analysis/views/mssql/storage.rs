//! Bind storage observations to the owner's pure storage interpreter.
use crate::{SnapshotDraft as Snapshot, StorageReport, telemetry::*};
use culprit_model::{Result, locate_error};
use culprit_mssql::resources::space::report::{self as owner, StorageObservationRow, StorageRow};

// bridge(core-cut): removed by the Core re-export sweep
pub use owner::MAX_STORAGE_ENTRIES;

mod allocations;
#[cfg(test)]
mod tempdb_log;
pub(crate) use allocations::AllocationEvidence;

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
    explain(&StorageRead::from_source(&read.description, read.observations.clone(), read.read_complete)?)
}

pub fn explain(read: &StorageRead) -> Result<StorageReport> {
    if !read.is_valid() {
        return Err(locate_error!(CollectionStop::InvalidPage.error()));
    }
    let rows = read
        .observations
        .iter()
        .map(|row| {
            let typed = match &row.body {
                crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                    crate::facts::MssqlFact::MssqlDatabaseFile(file),
                )) => StorageRow::DatabaseFile(file.as_ref()),
                crate::ObservationBody::OperationalSpace(space) => StorageRow::OperationalSpace(space),
                _ => return Err(locate_error!(CollectionStop::InvalidPage.error())),
            };
            Ok(StorageObservationRow { source: &row.source, key: &row.key, row: typed })
        })
        .collect::<Result<Vec<_>>>()?;
    let file_summary = crate::analysis::views::mssql::file_summary::explain(read);
    owner::render(read.target.clone(), read.context.clone(), &read.sources, &rows, read.read_complete, file_summary)
}

#[cfg(test)]
pub(crate) mod tests;
