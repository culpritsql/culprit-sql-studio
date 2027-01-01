//! Bounded application projections of the same native catalog used by background capture.
pub mod capture;
pub mod changes;
use crate::{
    row::{NativeRow, invalid_data},
    session::{ReadError, SqlServerSession},
    sql_parameter::SqlParameter,
};
use culprit_model::Result;
use culprit_protocol::CollectionStop;

pub mod audit_trail;
pub mod columns;
pub mod columnstore_rowgroups;
pub mod database_properties;
pub mod full_text_populations;
pub mod index_operations;
pub mod indexes;
pub mod missing_indexes;
pub mod native_counter_fields;
pub mod optional_columns;
pub mod table_memory;
pub mod tables;

pub mod constraints;
pub mod foreign_keys;
pub mod partitions;
pub mod server_start;
pub mod settings;
pub mod statistics;
pub mod triggers;
pub mod visibility;

/// Request one overflow witness in TOP (@P1) and in the transport. A truncated catalog
/// cannot establish absence, so publish no partial rows.
async fn bounded_rows(reader: &mut impl SqlServerSession, sql: &str, limit: usize) -> Result<Vec<NativeRow>> {
    let requested = limit.checked_add(1).ok_or_else(invalid_data)?;
    let parameter = crate::row::narrow::<i64>(requested)?;
    let rows =
        reader.query(sql, vec![SqlParameter::Integer(parameter)], requested).await.map_err(ReadError::into_error)?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    Ok(rows)
}
