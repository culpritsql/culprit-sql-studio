//! Only confirmed catalogue reads can contribute forwarded fetches or contention.
use crate::catalog::projection::{ProjectedIndex, ProjectedTable};
use crate::catalog::reads::index_operations::application;
use culprit_model::{Coverage, ErrorCode};

pub async fn collect(
    sessions: &impl crate::scan::ScanSessions,
    probe: &crate::probe::Probe,
    tables: &mut [ProjectedTable],
    indexes: &mut [ProjectedIndex],
) -> Coverage {
    let mut reader = sessions.application();
    let result = application(&mut reader).await;
    let result = crate::session::finish(&mut reader, result).await;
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
