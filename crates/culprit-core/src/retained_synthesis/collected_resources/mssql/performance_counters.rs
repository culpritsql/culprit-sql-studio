//! The authenticated original Operational capture owns coverage and clocks; no live read or hydration occurs.
use super::super::{CapturedState, DeliveryProblem, EvidenceCapture, Result, SnapshotDataset, invalid};
use crate::collected_resource_analysis::CollectedPerformanceCounterAnalysis;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;

pub fn performance_counters_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedPerformanceCounterAnalysis> {
    performance_counters_with(capture, roster)
}

fn performance_counters_with(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedPerformanceCounterAnalysis> {
    let dataset = capture.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?.dataset;
    if !matches!(
        dataset,
        SnapshotDataset::Operational
            | SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::DatabasePerformanceCounters))
    ) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let input = CapturedState::sources(capture, dataset)?
        .into_iter()
        .find(|input| input.coverage.source == crate::source_id::PERFORMANCE_COUNTERS)
        .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let rows = input.rows();
    let engine =
        culprit_model::engine_access::EngineAccess::admitted(roster.require(&capture.source().target.engine())?);
    let report = culprit_core::analysis::performance_counters::explain_source_in(
        capture.source(),
        input.coverage,
        rows,
        capture.is_read_complete(),
        engine,
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedPerformanceCounterAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report: Box::new(report),
    })
}
