//! The driver owns session settlement and records coverage from the declared catalog read.
use culprit_model::{Coverage, ErrorCode};
use culprit_mssql_knowledge::catalog::projection::{ProjectedIndex, ProjectedTable};
pub(crate) use culprit_mssql_knowledge::catalog::reads::index_operations::application;
#[cfg(test)]
pub(crate) use culprit_mssql_knowledge::catalog::reads::index_operations::{Layout, decode, select_sql};

#[cfg(test)]
pub(crate) mod targeted {
    pub(crate) use culprit_mssql_knowledge::catalog::reads::index_operations::targeted::*;
    pub(crate) mod tests;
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
