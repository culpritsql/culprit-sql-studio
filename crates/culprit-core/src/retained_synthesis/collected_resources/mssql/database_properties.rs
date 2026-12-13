use super::super::{
    CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, database_properties_read,
};
use crate::collected_resource_analysis::CollectedDatabasePropertiesAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;
use culprit_mssql::catalog::database_properties::DATABASE_PROPERTIES_SOURCE;

pub fn database_properties_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedDatabasePropertiesAnalysis> {
    database_properties_with(capture, roster)
}

fn database_properties_with(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedDatabasePropertiesAnalysis> {
    let input = CapturedState::sources(capture, SnapshotDataset::Operational)?
        .into_iter()
        .find(|input| input.coverage.source == DATABASE_PROPERTIES_SOURCE)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let rows = input.into_rows().into_iter().cloned().collect();
    let read = database_properties_read(capture.source(), rows, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let engine = roster.require(&capture.source().target.engine())?;
    let report = culprit_mssql::catalog::database_properties::explain(&read, engine)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedDatabasePropertiesAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
