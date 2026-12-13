//! Bind indexed-view catalog observations to the owner's pure indexed-views interpreter.

use super::table_catalog::MssqlCatalogEvidence;
use crate::{SnapshotDraft as Snapshot, telemetry::*};
use culprit_model::{Result, locate_error};
use culprit_mssql::catalog::indexes::indexed_views_report::{self as owner, IndexedViewsReport, invalid};
use culprit_mssql_portable::reports::catalog::MssqlIndexParentKind;

pub fn explain_snapshot(snapshot: &Snapshot) -> Result<Option<IndexedViewsReport>> {
    let Some(catalog) = crate::facts::mssql::indexed_views(snapshot) else { return Ok(None) };
    let mut sources =
        snapshot.sources.iter().filter(|source| source.source == culprit_model::coverage::sources::INDEXES);
    if snapshot.server.engine != culprit_portable_roster::engine_ids::MSSQL
        || !catalog.is_valid()
        || sources.next() != Some(&catalog.source)
        || sources.next().is_some()
    {
        return Err(locate_error!(invalid()));
    }
    owner::render_snapshot(
        &catalog.indexes,
        catalog.source.clone(),
        catalog.retained_index_rows,
        catalog.parent_prefix_complete,
    )
    .map(Some)
}

pub fn explain(evidence: MssqlCatalogEvidence<'_>) -> Result<IndexedViewsReport> {
    let context = evidence.validate(SnapshotDataset::Indexes)?;
    let native = evidence.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let [coverage] = native.sources.as_slice() else { return Err(locate_error!(invalid())) };
    let indexes = evidence
        .observations
        .iter()
        .filter_map(|row| match &row.body {
            crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(crate::facts::MssqlFact::MssqlIndex(
                index,
            ))) if index.parent_kind == MssqlIndexParentKind::IndexedView => {
                Some((index.as_ref(), Some(row.key.as_str())))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut report = owner::render_entries(&indexes, evidence.source.clone(), Some(evidence.read_complete))?;
    report.context = Some(context);
    report.native_index_rows = Some(coverage.records);
    report.observed_index_rows = evidence.observations.len() as u32;
    Ok(report)
}

pub fn explain_captured(read: &CapturedOperationalRead) -> Result<IndexedViewsReport> {
    let source = super::table_catalog::original_outcome(read, owner::partial_message(), owner::source_error_message)?;
    explain(MssqlCatalogEvidence {
        description: &read.description,
        observations: &read.observations.iter().collect::<Vec<_>>(),
        source: &source,
        read_complete: read.read_complete,
    })
}

pub fn explain_recorded(original: &RecordedOperationalRead) -> Result<IndexedViewsReport> {
    match original {
        RecordedOperationalRead::Captured { read } => explain_captured(read),
        RecordedOperationalRead::Unavailable { reason } => Ok(owner::unavailable(reason)),
    }
}

#[cfg(test)]
mod tests;
