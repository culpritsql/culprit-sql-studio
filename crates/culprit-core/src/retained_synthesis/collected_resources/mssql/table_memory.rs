//! Reuse the original OperationalSamples read and pure interpreter; never query current catalog metadata.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedTableMemoryAnalysis;
use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;
pub fn table_memory(capture: &EvidenceCapture) -> Result<CollectedTableMemoryAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory)))?;
    let rows = input.rows();
    let report =
        culprit_core::telemetry::table_memory_from_original(capture.source(), rows, capture.is_read_complete())?;
    Ok(CollectedTableMemoryAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
