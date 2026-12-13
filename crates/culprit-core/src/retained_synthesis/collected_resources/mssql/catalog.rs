//! One selected catalog read serves each archive report. The native interpreter
//! reconstructs coverage from the actual row count and recorded header.
use super::super::{CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, invalid};
use crate::collected_resource_analysis::{
    CollectedIndexConfigurationAnalysis, CollectedIndexedViewsAnalysis, CollectedTableFullTextAnalysis,
    CollectedTableTemporalAnalysis,
};
use crate::retained_synthesis::remap_integrity;
use culprit_evidence::original_projection::context::from_capture;
use culprit_model::locate_error;
use culprit_mssql::catalog::interpretation::{CatalogOriginal, CatalogSource};

fn original<'a>(capture: &'a EvidenceCapture, input: CapturedState<'a>) -> Result<CatalogOriginal<'a>> {
    crate::analysis::table_catalog::original(
        capture.source(),
        input.into_rows().into_iter(),
        CatalogSource::Recorded,
        capture.is_read_complete(),
    )
}

pub fn table_temporal(capture: &EvidenceCapture) -> Result<CollectedTableTemporalAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Tables)?;
    let report = original(capture, input)
        .and_then(CatalogOriginal::temporal)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedTableTemporalAnalysis { context: from_capture(capture), report: Box::new(report) })
}

pub fn table_full_text(capture: &EvidenceCapture) -> Result<CollectedTableFullTextAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Tables)?;
    let report = original(capture, input)
        .and_then(CatalogOriginal::full_text)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedTableFullTextAnalysis { context: from_capture(capture), report: Box::new(report) })
}

pub fn indexed_views(capture: &EvidenceCapture) -> Result<CollectedIndexedViewsAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Indexes)?;
    let report = original(capture, input)?.indexed_views()?;
    Ok(CollectedIndexedViewsAnalysis { context: from_capture(capture), report: Box::new(report) })
}

pub fn index_configuration(capture: &EvidenceCapture) -> Result<CollectedIndexConfigurationAnalysis> {
    let dataset = capture.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.dataset;
    if !matches!(dataset, SnapshotDataset::Indexes | SnapshotDataset::Tables) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let input = CapturedState::new(capture, dataset)?;
    let report = original(capture, input)?.configurations()?;
    Ok(CollectedIndexConfigurationAnalysis { context: from_capture(capture), report: Box::new(report) })
}
