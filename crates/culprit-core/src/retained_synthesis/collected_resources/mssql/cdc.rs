//! Authenticated original rows enter the same CDC interpretation as the local Outbox action.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedCdcAnalysis;
use crate::telemetry::MssqlDataset;

pub fn cdc(capture: &EvidenceCapture) -> Result<CollectedCdcAnalysis> {
    let mut rows = Vec::new();
    for source in CapturedState::sources(capture, SnapshotDataset::Mssql(MssqlDataset::Cdc))? {
        rows.extend(source.rows()?);
    }
    let report = culprit_core::analysis::cdc::explain(culprit_core::analysis::cdc::CdcEvidence {
        source: capture.source(),
        observations: &rows,
        read_complete: capture.is_read_complete(),
    })?;
    Ok(CollectedCdcAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
