//! Only confirmed catalogue reads can contribute forwarded fetches or contention.
use crate::catalog::index_operations::summary::CounterSource;
use crate::catalog::projection::{MssqlIndexExt, ProjectedIndex, ProjectedTable};
use crate::catalog::reads::index_operations::application;
use culprit_model::{
    Coverage,
    catalog::{IndexStat, TableStat},
};
use culprit_protocol::saved_scan::ScanCatalog;

/// The tables and indexes of a live scan, before the host has them.
struct Acquired<'a> {
    tables: &'a mut [ProjectedTable],
    indexes: &'a mut [ProjectedIndex],
}

impl ScanCatalog<MssqlIndexExt> for Acquired<'_> {
    fn each_table(&mut self, edit: &mut dyn FnMut(&mut TableStat)) {
        self.tables.iter_mut().for_each(|table| edit(&mut table.row));
    }

    fn each_index(&mut self, edit: &mut dyn FnMut(&IndexStat, &mut Option<MssqlIndexExt>)) {
        self.indexes.iter_mut().for_each(|index| edit(&index.row, &mut index.native));
    }
}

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
        Ok(read) => {
            read.summary.record(&mut Acquired { tables, indexes });
            for CounterSource { source, rows, gap } in read.summary.sources() {
                coverage.completed(source, rows);
                coverage.unread_counts(source, &read.unread_counts(source));
                if let Some(gap) = gap {
                    coverage.partial(source, gap);
                }
            }
        }
    }
    coverage
}
