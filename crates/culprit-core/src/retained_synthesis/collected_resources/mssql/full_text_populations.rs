//! Exact authenticated original rows, interpreted once without another database read or implicit recovery.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedFullTextPopulationAnalysis;
use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn full_text_populations(capture: &EvidenceCapture) -> Result<CollectedFullTextPopulationAnalysis> {
    let input =
        CapturedState::new(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::FullTextPopulations)))?;
    let rows = input.rows();
    let report = culprit_core::telemetry::full_text_populations_from_original(
        capture.source(),
        rows,
        capture.is_read_complete(),
    )?;
    Ok(CollectedFullTextPopulationAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
