//! Retained native diagnostics, never a complete event history or a link to a currently running connection.

use crate::read::QueryRead;
use crate::rows::Value;
use culprit_model::Result;
pub(crate) use culprit_mysql_knowledge::native_failures::error_log::{
    Availability, MAX_ROWS, MysqlErrorLogObservation, availability, decode, query,
};

pub(crate) mod context;

pub(crate) struct Observations {
    pub rows: Vec<MysqlErrorLogObservation>,
    pub truncated: bool,
}

pub(crate) async fn read<R: QueryRead>(reader: &mut R, limit: usize) -> Result<Observations> {
    if limit == 0 || limit > MAX_ROWS {
        return Err(culprit_protocol::CollectionStop::InvalidPage.error());
    }
    let mut rows = reader.read(&query(), vec![Value::UInt((limit + 1) as u64)], limit + 1).await?;
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    let rows = rows.iter().enumerate().map(|(position, row)| decode(row, position as u32)).collect::<Result<_>>()?;
    Ok(Observations { rows, truncated })
}

#[cfg(test)]
pub(crate) mod tests;
