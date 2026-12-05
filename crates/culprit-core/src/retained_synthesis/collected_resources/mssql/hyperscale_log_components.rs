//! The authenticated original source and body feed the same pure explanation as saved snapshots.
use super::super::*;
use crate::collected_resource_analysis::CollectedHyperscaleLogComponentAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::MssqlDataset;
use culprit_model::locate_error;
pub fn hyperscale_log_components(capture: &EvidenceCapture) -> Result<CollectedHyperscaleLogComponentAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Mssql(MssqlDataset::HyperscaleLogComponents))?;
    let observations = input.rows()?.into_iter().cloned().collect();
    let read = HyperscaleLogComponentRead::from_source(capture.source(), observations, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedHyperscaleLogComponentAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report: Box::new(
            culprit_core::analysis::hyperscale_log_components::explain(&read)
                .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?,
        ),
    })
}
