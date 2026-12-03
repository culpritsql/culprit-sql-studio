use super::super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedDatabasePropertiesAnalysis;
use culprit_core::locate_error;

pub fn database_properties(capture: &EvidenceCapture) -> Result<CollectedDatabasePropertiesAnalysis> {
    database_properties_with(capture, None)
}

pub fn database_properties_in(
    capture: &EvidenceCapture,
    roster: &culprit_core::Roster,
) -> Result<CollectedDatabasePropertiesAnalysis> {
    database_properties_with(capture, Some(roster))
}

fn database_properties_with(
    capture: &EvidenceCapture,
    roster: Option<&culprit_core::Roster>,
) -> Result<CollectedDatabasePropertiesAnalysis> {
    let input = CapturedState::sources(capture, SnapshotDataset::Operational)?
        .into_iter()
        .find(|input| input.coverage.source == DATABASE_PROPERTIES_SOURCE)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let rows = input.rows()?.into_iter().cloned().collect();
    let read = DatabasePropertiesRead::from_source(capture.source(), rows, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let report = match super::super::capture_access(capture, roster)? {
        Some(engine) => culprit_checks::database_properties::explain_in(&read, engine),
        None => culprit_checks::database_properties::explain(&read),
    }
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedDatabasePropertiesAnalysis {
        context: crate::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
