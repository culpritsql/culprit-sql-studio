//! The native stream owns batch delivery. Knowledge validates the window and every observed row.
#[cfg(test)]
use crate::instance;
#[cfg(test)]
use crate::read::{NativeRead, Parameter};
use crate::read::{NativeStreamRead, ReadError, invalid_data};
use culprit_model::Result;
#[cfg(test)]
use culprit_mssql_knowledge::resources::managed_instance::layout;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::resources::reads::history::managed_instance::*;
use culprit_mssql_knowledge::{row::NativeRow, session::StreamQuery};
use culprit_protocol::CollectionStop;

#[cfg(test)]
async fn read<R: NativeStreamRead>(
    reader: &mut R,
    window: &super::Window,
    layout: &Layout,
    limit: u32,
    owner: &instance::Context,
) -> Result<Read> {
    let query = HistoryRead::new(window, layout, limit)?;
    let rows = read_rows(reader, query.stream()).await?;
    query.finish(rows, owner)
}

pub(crate) async fn read_rows<R: NativeStreamRead>(reader: &mut R, query: StreamQuery) -> Result<Vec<NativeRow>> {
    reader.begin_stream(&query.sql, query.parameters, query.row_limit).await.map_err(ReadError::into_error)?;
    let mut rows = Vec::new();
    loop {
        let batch = reader.next_batch().await.map_err(ReadError::into_error)?;
        if batch.rows.is_empty() && !batch.complete {
            return Err(invalid_data());
        }
        if rows.len().saturating_add(batch.rows.len()) > query.row_limit {
            return Err(CollectionStop::RowLimit.error());
        }
        rows.extend(batch.rows);
        if batch.complete {
            break;
        }
    }

    Ok(rows)
}
#[cfg(test)]
pub(crate) mod tests;
