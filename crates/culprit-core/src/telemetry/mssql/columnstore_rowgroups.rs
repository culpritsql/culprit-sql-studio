//! Selected current catalog rows. Rowgroup numbers and HoBTs establish neither continuity nor reclaimable bytes.
use super::{CollectionDescription, NativeReadContext, Result};
use culprit_mssql::columnstore_rowgroups::MssqlColumnstoreRowgroup;
use culprit_mssql::facts::selected::SelectedRead;
use culprit_protocol::CollectionStop;

pub fn columnstore_point_fits_source(point: &MssqlColumnstoreRowgroup, source: &CollectionDescription) -> bool {
    matches!(source.selected_mssql_read(), Ok(SelectedRead::ColumnstoreRowgroups(read)) if read.contains(point))
}

pub fn columnstore_rowgroup_context(source: &CollectionDescription) -> Result<NativeReadContext> {
    let SelectedRead::ColumnstoreRowgroups(read) = source.selected_mssql_read()? else {
        return Err(culprit_model::locate_error!(CollectionStop::InvalidPage.error()));
    };
    Ok(read.into_context())
}

#[cfg(test)]
mod tests;
