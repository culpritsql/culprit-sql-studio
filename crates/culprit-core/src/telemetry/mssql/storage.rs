//! Qualify a native file against the original storage snapshot.
use super::CollectionDescription;
use crate::telemetry::storage::storage_scope_fits_source;
pub use culprit_mssql::resources::files::{MssqlDatabaseFile, MssqlDatabaseFileProfile, StorageFileSizeBasis};
use culprit_mssql::resources::space::read::StorageRow;

pub(crate) fn database_file_fits_source(file: &MssqlDatabaseFile, source: &CollectionDescription) -> bool {
    storage_scope_fits_source(source, StorageRow::DatabaseFile(file))
}
