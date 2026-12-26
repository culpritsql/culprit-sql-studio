//! Only confirmed catalogue reads can contribute forwarded fetches or contention.
use crate::catalog::index_operations::summary::{CounterSource, Summary};
use crate::catalog::projection::{MssqlIndexExt, ProjectedIndex, ProjectedTable};
use crate::catalog::reads::index_operations::application;
use culprit_model::{
    Coverage, IndexState,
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

/// SQL Server lists an index as disabled until its rebuild ends. It gives an index counters again when a rebuild begins,
/// and keeps them for some seconds if that is stopped. Only the scan can ask this, because it reads the counters right
/// after the indexes.
fn mark_rebuilds<'a>(counted: &Summary, indexes: impl Iterator<Item = &'a mut IndexStat>) {
    for index in indexes.filter(|index| index.is_disabled) {
        if counted.contention(&index.schema, &index.table, &index.name).is_some() {
            index.state = Some(IndexState::MaybeBuilding);
        }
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
            mark_rebuilds(&read.summary, indexes.iter_mut().map(|index| &mut index.row));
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

#[cfg(test)]
mod tests;
