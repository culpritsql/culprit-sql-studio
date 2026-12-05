//! The SQL Server worker question can be addressed to a shared resource.
use super::*;

pub use culprit_mssql::source_read::SharedResourceReadScope;

/// These implemented local profiles preserve their actual role on ordinary snapshot originals.
pub fn local_resource_header_is_valid(snapshot: &StateSnapshotDescription) -> bool {
    snapshot.is_valid()
        && (matches!(snapshot.dataset, SnapshotDataset::Cleanup | SnapshotDataset::Mssql(MssqlDataset::TaskSpace))
            || snapshot.dataset.is_mssql_database_catalog())
}
