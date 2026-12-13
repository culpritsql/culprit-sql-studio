//! The selected original Indexes source is interpreted without native reads or a current-catalog name join.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedIndexedViewsAnalysis;
use culprit_model::coverage::read_outcome;
pub fn indexed_views(capture: &EvidenceCapture) -> Result<CollectedIndexedViewsAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Indexes)?;
    let rows = input.rows()?;
    let source = read_outcome(input.coverage, rows.len(), capture.is_read_complete())?;
    let report =
        culprit_core::analysis::indexed_views::explain(culprit_core::analysis::table_catalog::MssqlCatalogEvidence {
            description: capture.source(),
            observations: &rows,
            source: &source,
            read_complete: capture.is_read_complete(),
        })?;
    Ok(CollectedIndexedViewsAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
