//! Only confirmed catalogue reads can contribute forwarded fetches or contention.
use crate::catalog::projection::{ProjectedIndex, ProjectedTable};
use crate::catalog::reads::index_operations::application;
use culprit_model::Coverage;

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
            let error = crate::sources::permission_hint(error, || probe.grant_hint());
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
                let key = (index.row.schema.clone(), index.row.table.clone(), index.row.name.clone());
                if let Some(contention) = summary.contention.get(&key) {
                    index.native.get_or_insert_default().contention = Some(contention.clone());
                }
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
