//! Project the original storage file rows for the owner's census.
use super::{StorageFileSizeBasis, StoragePopulation, StorageRead};
use crate::facts::{EngineFact, MssqlFact};
use culprit_model::storage_summary::StorageFileSummary;
use culprit_mssql::storage_file_census::{self as owner, File, Read, Row};

impl StorageRead {
    pub(crate) fn file_census(&self) -> Option<Read<'_>> {
        let source = self.sources.iter().find(|source| source.source == crate::source_id::FILE_CAPACITY)?;
        let rows = self
            .observations
            .iter()
            .filter(|row| row.source == source.source)
            .map(|row| match &row.body {
                crate::ObservationBody::Engine(EngineFact::Mssql(MssqlFact::MssqlDatabaseFile(file))) => {
                    Row::File(File {
                        kind: file.kind,
                        observed_at: &file.observed_at,
                        database_id: &file.native_database_id,
                        allocated_size: file.size_basis == StorageFileSizeBasis::Allocated,
                        size_pages: &file.size_pages,
                        used_pages: file.used_pages.as_deref(),
                    })
                }
                crate::ObservationBody::OperationalSpace(space)
                    if space.population == StoragePopulation::WritableOnlineDataFilegroups =>
                {
                    Row::WritableDataFilegroups { observed_at: &space.observed_at }
                }
                _ => Row::Other,
            })
            .collect();
        Some(Read { target: &self.target, context: &self.context, source, rows })
    }
}

pub(crate) fn explain(read: &StorageRead) -> Option<Box<StorageFileSummary>> {
    owner::explain(&read.file_census()?)
}

#[cfg(test)]
mod tests;
