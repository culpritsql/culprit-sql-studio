//! Authenticated wait captures reuse the same exact explanation as saved scans, without another source read.
use crate::collected_resource_analysis::CollectedWaitCounterAnalysis;
use crate::retained_synthesis::collected_resources::*;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::NativeDataset;
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::locate_error;
use culprit_mssql_portable::capture::MssqlDataset;
use culprit_protocol::wait_semantics::WaitCounterObservation;

pub fn wait_counters(capture: &EvidenceCapture) -> Result<CollectedWaitCounterAnalysis> {
    wait_counters_impl(capture, None)
}

pub fn wait_counters_in(
    capture: &EvidenceCapture,
    roster: &culprit_model::Roster,
) -> Result<CollectedWaitCounterAnalysis> {
    wait_counters_impl(capture, Some(roster))
}

fn wait_counters_impl(
    capture: &EvidenceCapture,
    roster: Option<&culprit_model::Roster>,
) -> Result<CollectedWaitCounterAnalysis> {
    let sources = CapturedRows::<WaitCounterObservation>::sources(
        capture,
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::WaitCounters)),
    )?;
    let observations = sources.into_iter().flat_map(CapturedRows::into_rows).cloned().collect();
    let read = capture
        .source()
        .wait_counter_snapshot(observations, capture.is_read_complete())
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let engine = match roster {
        Some(roster) => {
            roster.admit_value(&(capture.source(), &read))?;
            roster.require(&capture.source().target.engine())?.id()
        }
        None => capture.source().target.engine(),
    };
    let report = culprit_core::analysis::wait_counters::explain(&read, engine)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(CollectedWaitCounterAnalysis {
        context: culprit_evidence::original_projection::context::from_capture(capture),
        report,
    })
}
