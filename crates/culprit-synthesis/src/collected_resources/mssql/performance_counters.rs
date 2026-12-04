//! The authenticated original Operational capture owns coverage and clocks; no live read or hydration occurs.
use super::super::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedPerformanceCounterAnalysis;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::telemetry::MssqlDataset;
use culprit_model::locate_error;

pub fn performance_counters_in(
    capture: &EvidenceCapture,
    roster: &culprit_core::Roster,
) -> Result<CollectedPerformanceCounterAnalysis> {
    performance_counters_with(capture, roster)
}

fn performance_counters_with(
    capture: &EvidenceCapture,
    roster: &culprit_core::Roster,
) -> Result<CollectedPerformanceCounterAnalysis> {
    let dataset = capture.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.dataset;
    if !matches!(
        dataset,
        SnapshotDataset::Operational | SnapshotDataset::Mssql(MssqlDataset::DatabasePerformanceCounters)
    ) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let input = CapturedState::sources(capture, dataset)?
        .into_iter()
        .find(|input| input.coverage.source == culprit_core::source_id::PERFORMANCE_COUNTERS)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let rows = input.rows()?;
    let engine = culprit_core::EngineAccess::admitted(roster.require(&capture.source().target.engine())?);
    let report = culprit_checks::performance_counters::explain_source_in(
        capture.source(),
        input.coverage,
        &rows,
        capture.is_read_complete(),
        engine,
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedPerformanceCounterAnalysis {
        context: crate::collected_context::from_capture(capture),
        report: Box::new(report),
    })
}
