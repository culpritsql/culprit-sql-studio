//! Bind the selected storage read to the native file summary.
use super::StorageRead;
use culprit_model::storage_summary::StorageFileSummary;
use culprit_mssql::storage_file_census;

pub(crate) fn explain(read: &StorageRead) -> Option<Box<StorageFileSummary>> {
    storage_file_census::explain(&read.file_census()?)
}

#[cfg(test)]
mod tests;
