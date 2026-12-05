//! Original retained table rows enter the same catalog explanation as a scan, without a current database join.
use super::super::*;
use crate::remap_integrity;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::{TableFullTextReport, collected_resource_analysis::CollectedTableFullTextAnalysis, locate_error};

pub fn table_full_text(capture: &EvidenceCapture) -> Result<CollectedTableFullTextAnalysis> {
    let input = CapturedState::new(capture, SnapshotDataset::Tables)?;
    let rows = input.rows()?;
    let report = explain(capture.source(), input.coverage, &rows, capture.is_read_complete())?;
    Ok(CollectedTableFullTextAnalysis {
        context: crate::collected_context::from_capture(capture),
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
    observations: &[&culprit_core::Observation],
    read_complete: bool,
) -> Result<TableFullTextReport> {
    let source = read_outcome(coverage, observations.len(), read_complete)?;
    culprit_checks::table_full_text::explain(culprit_checks::table_catalog::MssqlCatalogEvidence {
        description,
        observations,
        source: &source,
        read_complete,
    })
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
}
