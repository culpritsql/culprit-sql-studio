//! Authenticated original rows enter the same CDC interpretation as the local Outbox action.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedCdcAnalysis;
use crate::telemetry::NativeDataset;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn cdc(capture: &EvidenceCapture) -> Result<CollectedCdcAnalysis> {
    let rows = CapturedState::sources(capture, SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::Cdc)))?
        .into_iter()
        .flat_map(CapturedState::into_rows);
    let report = culprit_core::telemetry::cdc_from_original(capture.source(), rows, capture.is_read_complete())?;
    Ok(CollectedCdcAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
