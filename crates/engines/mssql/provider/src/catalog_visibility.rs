//! Database-wide metadata visibility is required before treating an empty catalog as absence.
use crate::read::{NativeRead, ReadError, invalid_data, optional_boolean};
use culprit_model::Result;
pub(crate) async fn complete<R: NativeRead>(reader: &mut R) -> Result<bool> {
    let rows = reader
        .query(culprit_mssql_knowledge::catalog::visibility::DATABASE_METADATA, vec![], 2)
        .await
        .map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    Ok(optional_boolean(row, "metadata_visibility")? == Some(true))
}
