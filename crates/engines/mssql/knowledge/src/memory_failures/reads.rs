//! Supported retained OOM snapshots. This DMV is unsupported on boxed SQL Server even when its object exists.
//! Native row positions belong to this capture, not to a persistent event feed. Event time has no established
//! offset; native causes are heuristic and the diagnostic factor identifies no responsible query.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-out-of-memory-events
use crate::memory_failures::{
    Availability, MssqlOutOfMemoryObservation, NATIVE_ROWS, PLATFORM_SQL, history_sql, qualify_read_error,
};
use crate::row::{integer, invalid_data};
use crate::session::{ReadError, SqlServerSession};
use crate::sql_parameter::SqlParameter;
use culprit_model::{Error, ErrorCode, Result};
use culprit_protocol::CollectionStop;

/// None is a known unsupported boxed SQL Server product. Other failures retain their native error; no fallback.
pub async fn read<R: SqlServerSession>(
    reader: &mut R,
    limit: usize,
) -> Result<Option<Vec<MssqlOutOfMemoryObservation>>> {
    if limit == 0 {
        return Err(CollectionStop::RowLimit.error());
    }
    let platform = reader.query(PLATFORM_SQL, vec![], 1).await.map_err(ReadError::into_error)?;
    if platform.len() != 1 {
        return Err(invalid_data());
    }
    match Availability::from_edition(integer(&platform[0], "edition")?) {
        Availability::ManagedInstance | Availability::AzureDatabase => {}
        Availability::Boxed => return Ok(None),
        Availability::Unsupported => {
            return Err(Error::new(ErrorCode::Unsupported, culprit_model::t!("collection.unsupported")));
        }
    }
    events(reader, limit).await.map(Some)
}

/// For a caller that already knows that this product has the view.
pub async fn events<R: SqlServerSession>(reader: &mut R, limit: usize) -> Result<Vec<MssqlOutOfMemoryObservation>> {
    let limit = limit.min(NATIVE_ROWS);
    let rows = reader
        .query(&history_sql(), vec![SqlParameter::Integer((limit + 1) as i64)], limit + 1)
        .await
        .map_err(|error| qualify_read_error(error.into_error()))?;
    if rows.len() > limit {
        return Err(CollectionStop::RowLimit.error());
    }
    rows.iter().enumerate().map(|(position, row)| MssqlOutOfMemoryObservation::decode(row, position)).collect()
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
#[cfg(test)]
mod tests;
