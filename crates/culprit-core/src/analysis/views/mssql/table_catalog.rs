//! One table or index of a scan, for a caller that shows it on its own.
use crate::{IndexStat, SnapshotDraft as Snapshot, TableStat};
use culprit_model::Result;
use culprit_mssql::catalog::{
    indexes::configuration_report::IndexConfigurationReport,
    interpretation::scan::{CatalogScan, Index, Table},
    tables::{TableFullTextReport, TableTemporalReport},
};

fn scan(snapshot: &Snapshot) -> CatalogScan<'_> {
    CatalogScan { engine: &snapshot.server.engine, sources: &snapshot.sources }
}

fn table(table: &TableStat) -> Option<Table<'_>> {
    Some((&table.base, table.mssql()?).into())
}

pub fn full_text_for_tables(snapshot: &Snapshot, tables: &[TableStat]) -> Result<Option<TableFullTextReport>> {
    scan(snapshot).full_text(tables.iter().filter_map(table))
}

pub fn temporal_for_tables(snapshot: &Snapshot, tables: &[TableStat]) -> Result<Option<TableTemporalReport>> {
    scan(snapshot).temporal(tables.iter().filter_map(table))
}

pub fn explain_index(snapshot: &Snapshot, index: &IndexStat) -> Result<Option<IndexConfigurationReport>> {
    let native = index.mssql().map(|native| Index::from((&index.base, native)));
    scan(snapshot).indexes(native.into_iter())
}

pub fn explain_heap(snapshot: &Snapshot, heap: &TableStat) -> Result<Option<IndexConfigurationReport>> {
    scan(snapshot).heaps(table(heap).into_iter())
}

#[cfg(test)]
mod full_text_tests;
#[cfg(test)]
mod temporal_tests;
