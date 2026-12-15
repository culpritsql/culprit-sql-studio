//! The authenticated original source and body feed the same pure explanation as saved snapshots.
use super::super::{CapturedState, EvidenceCapture, Result, SnapshotDataset};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mssql::resources::hyperscale_log_components::HyperscaleLogComponentReport;
use culprit_mssql_portable::capture::MssqlDataset;
pub fn hyperscale_log_components_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<Box<HyperscaleLogComponentReport>>> {
    roster.require(&capture.source().target.engine())?;
    super::super::admit_selected(capture, roster)?;
    hyperscale_log_components(capture)
}

pub fn hyperscale_log_components(
    capture: &EvidenceCapture,
) -> Result<CollectedResourceAnalysis<Box<HyperscaleLogComponentReport>>> {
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
    Ok(capture.with_report(Box::new(report)))
}
