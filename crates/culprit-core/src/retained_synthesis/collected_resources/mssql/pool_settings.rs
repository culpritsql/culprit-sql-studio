//! Original Settings rows reuse the same pure report as authenticated local originals.
use super::super::{EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_mssql::resources::pool::settings::report::PoolSettingsReport;
use culprit_protocol::settings::SettingObservation;
pub fn pool_settings_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<Box<PoolSettingsReport>>> {
    roster.require(&capture.source().target.engine())?;
    super::super::admit_selected(capture, roster)?;
    pool_settings(capture)
}

pub fn pool_settings(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<Box<PoolSettingsReport>>> {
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
    Ok(capture.with_report(Box::new(report)))
}
