//! Expected view-availability failures finish on the original native owner; other failures retire it.
use super::*;
use crate::activity::reads::visibility::{MISSING_RIGHT_ERRORS, is_missing_right};
use crate::sql_parameter::SqlParameter;
use culprit_model::{Error, ErrorCode};

pub const AVAILABILITY_ERROR: &str = "replication_source_error";
// https://learn.microsoft.com/sql/relational-databases/errors-events/database-engine-events-and-errors-0-to-999
// 208 is an unavailable object/interface. A missing column, procedure,
// timeout or other native fault is deliberately outside this source-result contract.
const INTERFACE_ERROR: i64 = 208;

pub enum NativeRows {
    Available(Vec<NativeRow>),
    Unavailable(Error),
}

pub async fn read<R: SqlServerSession>(reader: &mut R, sql: &str, limit: usize) -> Result<NativeRows> {
    let rows = reader.query(&guarded_sql(sql), vec![], limit).await.map_err(ReadError::into_error)?;
    availability(rows)
}

/// The same for a statement that names one database as its first parameter.
pub async fn read_about<R: SqlServerSession>(
    reader: &mut R,
    sql: &str,
    database: u32,
    limit: usize,
) -> Result<NativeRows> {
    let database = vec![SqlParameter::Integer(i64::from(database))];
    let rows = reader.query(&guarded_sql_about(sql), database, limit).await.map_err(ReadError::into_error)?;
    availability(rows)
}

pub(crate) fn guarded_sql(sql: &str) -> String {
    guarded(sql, "")
}

pub(crate) fn guarded_sql_about(sql: &str) -> String {
    guarded(sql, ",N'@P1 int',@P1")
}

fn guarded(sql: &str, parameters: &str) -> String {
    // Only this module's fixed metadata SELECTs enter this boundary. The nested native statement carries its
    // own monitoring marker because it can be recorded independently from the outer batch.
    let sql = crate::sql_parameter::nested_sql(&crate::statement_origin::monitoring_batch(sql));
    format!(
        "BEGIN TRY\n EXEC sys.sp_executesql {sql}{parameters};\nEND TRY\nBEGIN CATCH\n IF ERROR_NUMBER() NOT IN({MISSING_RIGHT_ERRORS},{INTERFACE_ERROR}) THROW;\n SELECT CAST(ERROR_NUMBER() AS bigint) AS {AVAILABILITY_ERROR};\nEND CATCH"
    )
}

pub fn availability(rows: Vec<NativeRow>) -> Result<NativeRows> {
    if !rows.iter().any(|row| row.columns().any(|(name, _)| name == AVAILABILITY_ERROR)) {
        return Ok(NativeRows::Available(rows));
    }
    let row = only(&rows)?;
    if row.columns().count() != 1 {
        return Err(invalid_data());
    }
    let number = integer(row, AVAILABILITY_ERROR)?;
    let code = if is_missing_right(number) {
        ErrorCode::PermissionDenied
    } else if number == INTERFACE_ERROR {
        // Error 208 can describe a missing or metadata-hidden object. It is unavailable on this connection,
        // never proof that replication is absent or unsupported by the product.
        ErrorCode::Unsupported
    } else {
        return Err(invalid_data());
    };
    Ok(NativeRows::Unavailable(Error::new(code, culprit_model::t!("provider.mssql.replication.native_unavailable"))))
}

#[cfg(test)]
mod tests;
