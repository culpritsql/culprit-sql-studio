//! Retained native diagnostics, never a complete event history or a link to a currently running connection.

pub use crate::native_failures::error_log::{
    Availability, MAX_ROWS, MysqlErrorLogObservation, availability, decode, query,
};
use crate::reads::session::QueryRead;
use crate::reads::session::Value;
use culprit_model::Result;

pub mod context;

pub struct Observations {
    pub rows: Vec<MysqlErrorLogObservation>,
    pub truncated: bool,
}

pub async fn read<R: QueryRead>(reader: &mut R, limit: usize) -> Result<Observations> {
    if limit == 0 || limit > MAX_ROWS {
        return Err(culprit_protocol::CollectionStop::InvalidPage.error());
    }
    let mut rows = reader.read(&query(), vec![Value::UInt((limit + 1) as u64)], limit + 1).await?;
    let truncated = rows.len() > limit;
    rows.truncate(limit);
    let mut rows = rows.iter().map(|row| decode(row, 0)).collect::<Result<Vec<_>>>()?;
    // The server chose them by what they say. In the answer they follow each other as in the log.
    rows.sort_by(|one, other| one.logged_at.cmp(&other.logged_at));
    (0..).zip(&mut rows).for_each(|(position, row)| row.position = position);
    Ok(Observations { rows, truncated })
}

#[cfg(any(test, feature = "native-test-support"))]
pub mod tests;
