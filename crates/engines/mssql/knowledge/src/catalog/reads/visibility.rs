//! Database-wide metadata visibility is required before treating an empty catalog as absence.
use crate::{
    row::{invalid_data, optional_boolean},
    session::{ReadError, SqlServerSession},
};
use culprit_model::Result;
pub async fn complete<R: SqlServerSession>(reader: &mut R) -> Result<bool> {
    let rows =
        reader.query(crate::catalog::visibility::DATABASE_METADATA, vec![], 2).await.map_err(ReadError::into_error)?;
    let [row] = rows.as_slice() else { return Err(invalid_data()) };
    Ok(optional_boolean(row, "metadata_visibility")? == Some(true))
}
