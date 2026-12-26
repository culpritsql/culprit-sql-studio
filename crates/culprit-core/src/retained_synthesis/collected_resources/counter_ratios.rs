//! Counter fractions reuse original authenticated sets and source clocks, without source access or hydration.
use super::{CapturedState, EvidenceCapture, Result, SnapshotDataset, invalid};
use crate::collected_resource_analysis::CollectedResourceAnalysis;
use crate::retained_synthesis::remap_integrity;
use culprit_model::locate_error;
use culprit_mssql_portable::reports::performance::CounterRatioReport;

pub fn counter_ratios_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedResourceAnalysis<CounterRatioReport>> {
    roster.require(&capture.source().target.engine())?;
    super::admit_selected(capture, roster)?;
    counter_ratios(capture)
}

pub fn counter_ratios(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<CounterRatioReport>> {
    let input = CapturedState::selected(
        capture,
        SnapshotDataset::Operational,
        culprit_mssql::read_sources::resources::PERFORMANCE_COUNTERS.id,
    )?;
    let rows = input.rows();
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
            Ok(sample.as_ref())
        })
        .collect::<Result<Vec<_>>>()?;
    let outcome = input.outcome()?;
    let report =
        culprit_mssql::resources::performance::ratios::explain(samples, Some(&outcome), capture.is_read_complete())
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(capture.with_report(report))
}
