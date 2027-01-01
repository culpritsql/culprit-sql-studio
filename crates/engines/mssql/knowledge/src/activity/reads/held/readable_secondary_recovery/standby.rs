//! Whether a database that is in no availability group gets its changes from log backups that somebody restores.
use crate::row::{invalid_data, optional_boolean};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::Result;

/// A log can be restored there only while nobody is connected.
pub(super) const SQL: &str = "SELECT /* culprit */ is_in_standby FROM sys.databases \
                              WHERE database_id=CONVERT(int,@P1) OPTION(MAXDOP 1)";

/// `None` if the server doesn't show this database to the login.
pub(super) async fn read<R: SqlServerSession>(reader: &mut R, database: u32) -> Result<Option<bool>> {
    let parameters = vec![SqlParameter::Integer(i64::from(database))];
    let rows = reader.query(SQL, parameters, 2).await.map_err(ReadError::into_error)?;
    match rows.as_slice() {
        [] => Ok(None),
        [row] => optional_boolean(row, "is_in_standby"),
        _ => Err(invalid_data()),
    }
}
