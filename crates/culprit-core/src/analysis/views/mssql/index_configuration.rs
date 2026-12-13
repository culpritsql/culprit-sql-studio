//! Bind catalog configuration observations to the native configuration interpreter.
use super::table_catalog::{MssqlCatalogEvidence, captured, scan, table};
use crate::{
    IndexConfigurationReport, IndexStat, SnapshotDraft as Snapshot,
    telemetry::{CapturedOperationalRead, RecordedOperationalRead, SnapshotDataset},
};
use culprit_model::{Result, locate_error};
use culprit_mssql::catalog::{indexes::configuration_report as owner, interpretation::scan::Index};

fn index(stat: &IndexStat) -> Option<Index<'_>> {
    Some(Index { schema: &stat.schema, table: &stat.table, name: &stat.name, native: stat.mssql.as_ref()? })
}

pub fn explain_snapshot(snapshot: &Snapshot, dataset: SnapshotDataset) -> Result<Option<IndexConfigurationReport>> {
    let catalog = scan(snapshot);
    match dataset {
        SnapshotDataset::Indexes => catalog.indexes(snapshot.indexes.iter().filter_map(index)),
        SnapshotDataset::Tables => catalog.heaps(snapshot.tables.iter().filter_map(table)),
        _ => Err(locate_error!(owner::invalid())),
    }
}

pub fn explain_index(snapshot: &Snapshot, stat: &IndexStat) -> Result<Option<IndexConfigurationReport>> {
    scan(snapshot).indexes(index(stat).into_iter())
}

pub fn explain_heap(snapshot: &Snapshot, stat: &crate::TableStat) -> Result<Option<IndexConfigurationReport>> {
    scan(snapshot).heaps(table(stat).into_iter())
}

pub fn explain(evidence: MssqlCatalogEvidence<'_>) -> Result<IndexConfigurationReport> {
    evidence.bind()?.configurations()
}

pub fn explain_captured(read: &CapturedOperationalRead) -> Result<IndexConfigurationReport> {
    captured(read, owner::CAPTURE)?.configurations()
}

pub fn explain_recorded(original: &RecordedOperationalRead) -> Result<IndexConfigurationReport> {
    match original {
        RecordedOperationalRead::Captured { read } => explain_captured(read),
        RecordedOperationalRead::Unavailable { reason } => Ok(owner::unavailable(reason)),
    }
}

#[cfg(test)]
mod tests;
