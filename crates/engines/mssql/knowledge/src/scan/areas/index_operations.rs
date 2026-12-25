//! Only confirmed catalogue reads can contribute forwarded fetches or contention.
use crate::catalog::index_operations::summary::CounterSource;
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
                table.row.forwarded_fetches = summary.forwarded_fetches(&table.row.schema, &table.row.name);
            }
            for index in indexes {
                if let Some(contention) = summary.contention(&index.row.schema, &index.row.table, &index.row.name) {
                    index.native.get_or_insert_default().contention = Some(contention.clone());
                }
            }
            for CounterSource { source, rows, gap } in summary.sources() {
                coverage.completed(source, rows);
                if let Some(gap) = gap {
                    coverage.partial(source, gap);
                }
            }
        }
    }
    coverage
}
