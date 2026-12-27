//! Authenticated wait captures reuse the same exact explanation as saved scans, without another source read.
use super::{CollectionDescription, DeliveryProblem, EvidenceCapture, Result, WaitCounterSnapshot};
use crate::{
    collected_resource_analysis::CollectedResourceAnalysis, engines::wait_counters::WaitCounterEngine,
    retained_synthesis::remap_integrity,
};
use culprit_evidence::original_projection::state::CapturedRows;
use culprit_model::{Roster, locate_error};
use culprit_protocol::{reports::wait_counter_report::WaitCounterReport, wait_semantics::WaitCounterObservation};

pub fn wait_counters(capture: &EvidenceCapture) -> Result<CollectedResourceAnalysis<WaitCounterReport>> {
    wait_counters_impl(capture, None)
}

pub fn wait_counters_in(
    capture: &EvidenceCapture,
    roster: &Roster,
) -> Result<CollectedResourceAnalysis<WaitCounterReport>> {
    wait_counters_impl(capture, Some(roster))
}

fn wait_counters_impl(
    capture: &EvidenceCapture,
    roster: Option<&Roster>,
) -> Result<CollectedResourceAnalysis<WaitCounterReport>> {
    let engine = capture.source().target.engine();
    let own = WaitCounterEngine::of(&engine).ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    let sources = CapturedRows::<WaitCounterObservation>::sources(capture, own.dataset)?;
    let read = capture.source().retained_wait_counters(sources, capture.is_read_complete())?;
    if let Some(roster) = roster {
        roster.admit_value(&(capture.source(), &read))?;
        roster.require(&engine)?;
    }
    let report = crate::analysis::wait_counters::explain(&read, engine)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    Ok(capture.with_report(report))
}

impl CollectionDescription {
    pub(in crate::retained_synthesis) fn retained_wait_counters(
        &self,
        sources: Vec<CapturedRows<'_, WaitCounterObservation>>,
        read_complete: bool,
    ) -> Result<WaitCounterSnapshot> {
        let observations = sources.into_iter().flat_map(CapturedRows::into_rows).cloned().collect();
        self.wait_counters(observations, read_complete)
            .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))
    }
}
