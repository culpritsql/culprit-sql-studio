//! Authenticated wait captures reuse the same exact explanation as saved scans, without another source read.
use crate::collected_resources::*;
use crate::remap_integrity;
use culprit_core::collected_resource_analysis::CollectedWaitCounterAnalysis;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::telemetry::MssqlDataset;
use culprit_model::locate_error;

pub fn wait_counters(capture: &EvidenceCapture) -> Result<CollectedWaitCounterAnalysis> {
    wait_counters_impl(capture, None)
}

pub fn wait_counters_in(
    capture: &EvidenceCapture,
    roster: &culprit_core::Roster,
) -> Result<CollectedWaitCounterAnalysis> {
    wait_counters_impl(capture, Some(roster))
}

fn wait_counters_impl(
    capture: &EvidenceCapture,
    roster: Option<&culprit_core::Roster>,
) -> Result<CollectedWaitCounterAnalysis> {
    let sources = CapturedState::sources_for(
        capture,
        SnapshotDataset::Mssql(MssqlDataset::WaitCounters),
        EvidenceFamily::WaitCounterSamples,
    )?;
    let observations = sources
        .iter()
        .map(|source| source.wait_counters())
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .flatten()
        .cloned()
        .collect();
    let read = WaitCounterSnapshot::from_source(capture.source(), observations, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let engine = match roster {
        Some(roster) => {
            roster.admit_value(&(capture.source(), &read))?;
            roster.require(&capture.source().target.engine())?.id()
        }
        None => capture.source().target.engine(),
    };
    let report = culprit_checks::wait_counters::explain(&read, engine)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedWaitCounterAnalysis { context: crate::collected_context::from_capture(capture), report })
}
