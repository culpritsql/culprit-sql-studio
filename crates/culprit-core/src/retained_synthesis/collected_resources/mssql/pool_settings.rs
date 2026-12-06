//! Original Settings rows reuse the same pure report as authenticated local originals.
use super::super::{CapturedState, EvidenceCapture, EvidenceFamily, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedPoolSettingsAnalysis;
pub fn pool_settings(capture: &EvidenceCapture) -> Result<CollectedPoolSettingsAnalysis> {
    let inputs = CapturedState::sources_for(capture, SnapshotDataset::Settings, EvidenceFamily::SettingObservations)?;
    let mut rows = Vec::new();
    for input in inputs {
        rows.extend(input.settings()?);
    }
    let report =
        culprit_core::analysis::pool_settings::explain(culprit_core::analysis::pool_settings::PoolSettingsEvidence {
            source: capture.source(),
            observations: &rows,
            read_complete: capture.is_read_complete(),
        })?;
    Ok(CollectedPoolSettingsAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
