//! Exact authenticated original rows, interpreted once without another database read or implicit recovery.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedFullTextPopulationAnalysis;
use crate::telemetry::MssqlDataset;

pub fn full_text_populations(capture: &EvidenceCapture) -> Result<CollectedFullTextPopulationAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::FullTextPopulations))?;
    let rows = input.rows()?;
    let report = culprit_core::analysis::full_text_populations::explain(
        culprit_core::analysis::full_text_populations::FullTextPopulationEvidence {
            source: capture.source(),
            observations: &rows,
            read_complete: capture.is_read_complete(),
        },
    )?;
    Ok(CollectedFullTextPopulationAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
