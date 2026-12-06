use crate::read::{NativeRead, ReadError, integer, invalid_data, text};
use culprit_model::{Result, time::canonical_time};
pub(super) const CLOCK: &str = r#"SELECT /* culprit */ CONVERT(varchar(40),SYSUTCDATETIME(),127)+'Z' AS observed_at,
 HAS_PERMS_BY_NAME(DB_NAME(),'DATABASE','VIEW DEFINITION') AS metadata_visibility"#;

pub(super) async fn clock<R: NativeRead>(reader: &mut R) -> Result<(String, bool)> {
    let rows = reader.query(CLOCK, vec![], 1).await.map_err(ReadError::into_error)?;
    let row = rows.first().ok_or_else(invalid_data)?;
    Ok((canonical_time(&text(row, "observed_at")?)?, integer(row, "metadata_visibility")? == 1))
}
