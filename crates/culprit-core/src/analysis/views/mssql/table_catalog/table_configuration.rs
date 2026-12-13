//! Bind the selected scan tables or an authenticated original to SQL Server's catalog interpreter.
use super::{MssqlCatalogEvidence, scan, table};
use crate::{SnapshotDraft as Snapshot, TableStat};
use culprit_model::Result;
use culprit_mssql::catalog::tables::{TableFullTextReport, TableTemporalReport};

pub fn full_text_for_tables(snapshot: &Snapshot, tables: &[TableStat]) -> Result<Option<TableFullTextReport>> {
    scan(snapshot).full_text(tables.iter().filter_map(table))
}

pub fn temporal_for_tables(snapshot: &Snapshot, tables: &[TableStat]) -> Result<Option<TableTemporalReport>> {
    scan(snapshot).temporal(tables.iter().filter_map(table))
}

pub fn full_text_from_original(evidence: MssqlCatalogEvidence<'_>) -> Result<TableFullTextReport> {
    evidence.bind()?.full_text()
}

pub fn temporal_from_original(evidence: MssqlCatalogEvidence<'_>) -> Result<TableTemporalReport> {
    evidence.bind()?.temporal()
}

#[cfg(test)]
mod full_text_tests;
#[cfg(test)]
mod temporal_tests;
