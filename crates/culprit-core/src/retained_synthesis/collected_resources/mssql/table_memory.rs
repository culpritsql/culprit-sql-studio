//! Reuse the original OperationalSamples read and pure interpreter; never query current catalog metadata.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedTableMemoryAnalysis;
use crate::telemetry::MssqlDataset;
pub fn table_memory(capture: &EvidenceCapture) -> Result<CollectedTableMemoryAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::TableMemory))?;
    let rows = input.rows()?;
    let report =
        culprit_core::analysis::table_memory::explain(culprit_core::analysis::table_memory::TableMemoryEvidence {
            source: capture.source(),
            observations: &rows,
            read_complete: capture.is_read_complete(),
        })?;
    Ok(CollectedTableMemoryAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
