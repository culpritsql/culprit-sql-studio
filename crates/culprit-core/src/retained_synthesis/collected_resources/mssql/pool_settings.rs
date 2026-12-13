//! Original Settings rows reuse the same pure report as authenticated local originals.
use super::super::{EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedPoolSettingsAnalysis;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_protocol::settings::SettingObservation;
pub fn pool_settings(capture: &EvidenceCapture) -> Result<CollectedPoolSettingsAnalysis> {
    let inputs = CapturedRows::<SettingObservation>::sources(capture, SnapshotDataset::Settings)?;
    let mut rows = Vec::new();
    for input in inputs {
        rows.extend(input.into_rows());
    }
    let report =
        culprit_core::analysis::pool_settings::explain(culprit_core::analysis::pool_settings::PoolSettingsEvidence {
            source: capture.source(),
            observations: &rows,
            read_complete: capture.is_read_complete(),
        })?;
    Ok(CollectedPoolSettingsAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
