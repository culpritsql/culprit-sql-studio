//! One database-scoped native relation supplies scan projections and streamed index observations.
mod layout;
pub(crate) mod targeted;
use crate::read::{NativeRead, Parameter, ReadError};
use culprit_model::{Coverage, ErrorCode, Result};
use culprit_mssql_knowledge::catalog::{
    index_operations::{MssqlIndexOperations, summary},
    projection::{ProjectedIndex, ProjectedTable},
};
use culprit_protocol::CollectionStop;
pub(crate) use layout::{Layout, select_sql};

pub(crate) fn decode(row: &crate::value::Rec, layout: &Layout) -> Result<MssqlIndexOperations> {
    MssqlIndexOperations::decode(row, layout.counters())
}

const MAX_APPLICATION_ROWS: usize = 10_000;
async fn application<R: NativeRead>(reader: &mut R) -> Result<summary::Summary> {
    let layout = Layout::read(reader).await?.for_application();
    let rows = reader
        .query(
            &select_sql(&layout),
            vec![Parameter::Integer((MAX_APPLICATION_ROWS + 1) as i64)],
            MAX_APPLICATION_ROWS + 1,
        )
        .await
        .map_err(ReadError::into_error)?;
    if rows.len() > MAX_APPLICATION_ROWS {
        return Err(CollectionStop::RowLimit.error());
    }
    let decoded = rows.iter().map(|row| decode(row, &layout)).collect::<Result<Vec<_>>>()?;
    summary::summarize(&decoded)
}

pub(crate) async fn collect(
    pool: std::sync::Arc<crate::conn::Pool>,
    probe: &crate::probe::Probe,
    tables: &mut [ProjectedTable],
    indexes: &mut [ProjectedIndex],
) -> Coverage {
    let mut reader = crate::read::ReadSession::application(pool);
    let result = application(&mut reader).await;
    let result = reader.finish(result).await;
    let mut coverage = Coverage::default();
    match result {
        Err(error) => {
            let error = if error.code == ErrorCode::PermissionDenied && error.hint.is_none() {
                error.with_hint(probe.grant_hint())
            } else {
                error
            };
            for source in [&crate::sources::FORWARDED_FETCHES, &crate::sources::INDEX_CONTENTION] {
                coverage.source_failed(source, &error);
            }
        }
        Ok(summary) => {
            for table in tables {
                table.row.forwarded_fetches =
                    summary.forwarded.get(&(table.row.schema.clone(), table.row.name.clone())).copied();
            }
            for index in indexes {
                index.contention = summary
                    .contention
                    .get(&(index.row.schema.clone(), index.row.table.clone(), index.row.name.clone()))
                    .cloned();
            }
            for (source, complete, rows) in [
                (&crate::sources::FORWARDED_FETCHES, summary.forwarded_complete, summary.forwarded.len()),
                (&crate::sources::INDEX_CONTENTION, summary.contention_complete, summary.contention.len()),
            ] {
                coverage.completed(source, rows);
                if !complete {
                    coverage.partial(source, culprit_model::message!("provider.mssql.index_operations.partial"));
                }
            }
        }
    }
    coverage
}
#[cfg(any(test, all(feature = "native-test-support", debug_assertions)))]
pub(crate) mod fixture;
#[cfg(test)]
mod native_tests;
#[cfg(test)]
pub(crate) mod tests;
