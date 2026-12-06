//! Counter fractions reuse original authenticated sets and source clocks, without source access or hydration.
use super::{CapturedState, DeliveryProblem, EvidenceCapture, ObservationBody, Result, SnapshotDataset, invalid};
use crate::collected_resource_analysis::CollectedCounterRatioAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;

pub fn counter_ratios(capture: &EvidenceCapture) -> Result<CollectedCounterRatioAnalysis> {
    let sources = CapturedState::sources(capture, SnapshotDataset::Operational)?;
    let input = sources
        .into_iter()
        .find(|source| source.coverage.source == crate::source_id::PERFORMANCE_COUNTERS)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let rows = input.rows()?;
    let bounds = input.bounds()?;
    let samples = rows
        .iter()
        .map(|row| {
            let crate::ObservationBody::CounterSet(sample) = &row.body else {
                return Err(locate_error!(invalid()));
            };
            if sample.ratios.iter().any(|ratio| ratio.observed_at.as_deref().is_some_and(|at| !bounds.contains(at))) {
                return Err(locate_error!(invalid()));
            }
            Ok(sample.as_ref().clone())
        })
        .collect::<Result<Vec<_>>>()?;
    let outcome = input.outcome(rows.len())?;
    let report = culprit_core::analysis::counter_ratios::explain(&samples, Some(&outcome), capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedCounterRatioAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}
