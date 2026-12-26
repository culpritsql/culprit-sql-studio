//! Bind indexed-view observations to the native catalog interpreter.
use super::table_catalog::{MssqlCatalogEvidence, captured};
use crate::{
    SnapshotDraft as Snapshot,
    telemetry::{CapturedOperationalRead, RecordedOperationalRead},
};
use culprit_model::Result;
use culprit_mssql::catalog::indexes::indexed_views_report::{self as owner, IndexedViewsReport};

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<IndexedViewsReport>> {
    culprit_mssql::facts::scan::indexed_views(snapshot)
        .map(|catalog| owner::current(&snapshot.server.engine, &snapshot.sources, catalog))
        .transpose()
}

pub fn explain(evidence: MssqlCatalogEvidence<'_>) -> Result<IndexedViewsReport> {
    evidence.bind()?.indexed_views()
}

pub fn explain_captured(read: &CapturedOperationalRead) -> Result<IndexedViewsReport> {
    captured(read, owner::CAPTURE)?.indexed_views()
}

pub fn explain_recorded(original: &RecordedOperationalRead) -> Result<IndexedViewsReport> {
    match original {
        RecordedOperationalRead::Captured { read } => explain_captured(read),
        RecordedOperationalRead::Unavailable { reason } => Ok(owner::unavailable(reason)),
    }
}

#[cfg(test)]
mod tests;
