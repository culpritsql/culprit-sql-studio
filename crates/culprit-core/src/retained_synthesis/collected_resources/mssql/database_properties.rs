use super::super::{
    CapturedState, DATABASE_PROPERTIES_SOURCE, DeliveryProblem, EvidenceCapture, Result, Roster, SnapshotDataset,
    database_properties_read,
};
use crate::collected_resource_analysis::CollectedDatabasePropertiesAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;

pub fn database_properties_in(
    capture: &EvidenceCapture,
    roster: &crate::Roster,
) -> Result<CollectedDatabasePropertiesAnalysis> {
    database_properties_with(capture, roster)
}

fn database_properties_with(
    capture: &EvidenceCapture,
    roster: &crate::Roster,
) -> Result<CollectedDatabasePropertiesAnalysis> {
    let input = CapturedState::sources(capture, SnapshotDataset::Operational)?
        .into_iter()
        .find(|input| input.coverage.source == DATABASE_PROPERTIES_SOURCE)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let rows = input.rows()?.into_iter().cloned().collect();
    let read = database_properties_read(capture.source(), rows, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let engine = crate::EngineAccess::admitted(roster.require(&capture.source().target.engine())?);
    let report = culprit_core::analysis::database_properties::explain_in(&read, engine)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedDatabasePropertiesAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
