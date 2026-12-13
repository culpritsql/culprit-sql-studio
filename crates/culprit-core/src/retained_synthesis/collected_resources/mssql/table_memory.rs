//! Reuse the original OperationalSamples read and pure interpreter; never query current catalog metadata.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::telemetry::NativeDataset;
use culprit_mssql::operations::table_memory::TableMemoryReport;
use culprit_mssql_portable::capture::MssqlDataset;
pub fn table_memory(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<TableMemoryReport>>> {
    let input = CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory)))?;
    let rows = input.rows();
    let report =
        culprit_core::telemetry::table_memory_from_original(capture.source(), rows, capture.is_read_complete())?;
    Ok(capture.with_report(Box::new(report)))
}
