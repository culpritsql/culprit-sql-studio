//! Original retained table rows enter the same catalog explanation as a scan, without a current database join.
use super::super::{
    CapturedOperationalRead, CapturedState, CollectionDescription, EvidenceCapture, Result, SnapshotDataset, invalid,
};
use crate::collected_resource_analysis::CollectedTableFullTextAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::coverage::{StateSourceCoverage, read_outcome};
use culprit_model::locate_error;
use culprit_mssql_portable::reports::catalog::TableFullTextReport;

pub fn table_full_text(capture: &EvidenceCapture) -> Result<CollectedTableFullTextAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Tables)?;
    let rows = input.rows()?;
    let report = explain(capture.source(), input.coverage, &rows, capture.is_read_complete())?;
    Ok(CollectedTableFullTextAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}

pub fn from_read(read: &CapturedOperationalRead) -> Result<TableFullTextReport> {
    if !read.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let native = read.description.observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let [coverage] = native.sources.as_slice() else { return Err(locate_error!(invalid())) };
    explain(&read.description, coverage, &read.observations.iter().collect::<Vec<_>>(), read.read_complete)
}

fn explain(
    description: &CollectionDescription,
    coverage: &StateSourceCoverage,
    observations: &[&crate::Observation],
    read_complete: bool,
) -> Result<TableFullTextReport> {
    let source = read_outcome(coverage, observations.len(), read_complete)?;
    culprit_core::analysis::table_catalog::full_text_from_original(
        culprit_core::analysis::table_catalog::MssqlCatalogEvidence {
            description,
            observations,
            source: &source,
            read_complete,
        },
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
}
