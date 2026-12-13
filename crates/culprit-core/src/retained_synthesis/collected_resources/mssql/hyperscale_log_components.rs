//! The authenticated original source and body feed the same pure explanation as saved snapshots.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedHyperscaleLogComponentAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;
pub fn hyperscale_log_components(capture: &EvidenceCapture) -> Result<CollectedHyperscaleLogComponentAnalysis> {
    let input = CapturedState::new(
        capture,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::HyperscaleLogComponents)),
    )?;
    let report = culprit_core::analysis::hyperscale_log_components::explain_original(
        capture.source(),
        input.into_rows(),
        capture.is_read_complete(),
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedHyperscaleLogComponentAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
