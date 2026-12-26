//! Only confirmed catalogue reads can contribute forwarded fetches or contention.
use crate::catalog::index_operations::summary::{CounterSource, Summary};
use crate::catalog::projection::{MssqlIndexExt, ProjectedIndex, ProjectedTable};
use crate::catalog::reads::{index_operations::application, server_start};
use culprit_model::{
    CountedFrom, Coverage, IndexState, UtcInstant,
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

/// One start stands for all usage counters of a table. The forwarded fetches come from another connection, which another
/// server may have answered. So the table keeps the earlier of the two starts, or none.
fn date_forwarded<'a>(started: Option<&UtcInstant>, tables: impl Iterator<Item = &'a mut TableStat>) {
    for table in tables.filter(|table| table.forwarded_fetches.is_some()) {
        let both = table.counted_from.take().zip(started);
        table.counted_from = both.map(|(from, at)| CountedFrom { at: from.at.min(at.clone()), proof: from.proof });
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
    let dated = tables.iter().any(|table| table.row.counted_from.is_some());
    let started = match &result {
        Ok(read) if dated && !read.summary.forwarded.is_empty() => Some(server_start::read(&mut reader).await),
        _ => None,
    };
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
            if let Some(Err(error)) = &started {
                coverage.source_failed(&crate::sources::SERVER_START, error);
            }
            let started = started.and_then(Result::ok);
            date_forwarded(
                started.as_ref().map(|started| &started.from.at),
                tables.iter_mut().map(|table| &mut table.row),
            );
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
