//! Qualify a native file against the original storage snapshot.
use super::CollectionDescription;
use crate::telemetry::storage::storage_scope_fits_source;
pub use culprit_mssql::resources::files::{MssqlDatabaseFile, MssqlDatabaseFileProfile, StorageFileSizeBasis};

pub(crate) fn database_file_fits_source(file: &MssqlDatabaseFile, source: &CollectionDescription) -> bool {
    file.fits_target(&source.target) && storage_scope_fits_source(source, &file.observed_at, Some(&file.database))
}
