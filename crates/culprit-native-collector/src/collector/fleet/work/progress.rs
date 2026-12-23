//! Decide progress from the exact journaled request and a settled scheduled capture.
//! Query history has its own discovery cursor and interval receipts.

use super::{Checkpoint, Job, Outcome, state_failed};
use chrono::{DateTime, Utc};
use culprit_core::telemetry::{CollectionManifest, CollectionRequest, CollectionSelection, TelemetryCollection};
use culprit_model::{CaptureIdentity, Error, Result, error_detail::CollectionStop, locate_error, plan::digest};
use culprit_protocol::{CollectionStatus, FleetGap, FleetGapReason, TelemetryRange};

pub(super) struct Progress {
    pub(super) next: Checkpoint,
    /// The event carries the requested window when it expired. The journal keeps both causes.
    pub(super) event_gap: Option<TelemetryRange>,
    pub(super) durable_gaps: Vec<FleetGap>,
}

impl Progress {
    pub(super) fn on_complete(&self) -> Outcome {
        // Even a complete artifact can be a bounded prefix of the requested window.
        if self.next.pending.is_some() { Outcome::Failed } else { Outcome::Complete }
    }
}

#[derive(Debug)]
pub(super) enum Refusal {
    /// A rejected response leaves the pending write intact and can be reported as a failed capture.
    Capture(Error),
    /// A changed assignment or invalid journal state must stop this owner.
    Checkpoint(Error),
}

#[derive(PartialEq, Eq)]
enum Action {
    Retry,
    Complete,
    NativeRetention,
}

impl Checkpoint {
    pub(super) fn after_capture(
        mut self,
        job: &Job,
        manifest: &CollectionManifest,
        now: DateTime<Utc>,
    ) -> std::result::Result<Progress, Refusal> {
        if let Some(source) = &manifest.description {
            self.pin_target(&source.target).map_err(Refusal::Checkpoint)?;
        }
        let request = self.pending.as_ref().ok_or_else(|| Refusal::Checkpoint(locate_error!(state_failed())))?;
        let action = admit(request, manifest).map_err(Refusal::Capture)?;
        let gap = |range: &TelemetryRange, reason| {
            record_gap(job, range, reason, &manifest.capture, now).map_err(Refusal::Checkpoint)
        };
        let mut durable_gaps = Vec::new();
        let mut event_gap = self.pending_gap.clone();
        if let Some(range) = &event_gap {
            durable_gaps.push(gap(range, FleetGapReason::BackfillLimit)?);
        }
        if action != Action::Retry {
            if let Some((from, until)) = history_window(request) {
                self.last_until = Some(until.to_owned());
                if action == Action::NativeRetention {
                    let range = TelemetryRange::TimeWindow { from: from.to_owned(), until: until.to_owned() };
                    durable_gaps.push(gap(&range, FleetGapReason::NativeRetention)?);
                    event_gap = Some(range);
                }
            }
            self.pending = None;
            self.pending_gap = None;
        }
        Ok(Progress { next: self, event_gap, durable_gaps })
    }
}

fn history_window(request: &CollectionRequest) -> Option<(&str, &str)> {
    match &request.selection {
        CollectionSelection::ResourceHistory { from, until } | CollectionSelection::DeadlockHistory { from, until } => {
            Some((from, until))
        }
        _ => None,
    }
}

fn admit(request: &CollectionRequest, manifest: &CollectionManifest) -> Result<Action> {
    if &manifest.request != request {
        return Err(locate_error!(CollectionStop::InvalidPage.error(), "fleet.capture.manifest_matches_request"));
    }
    if let Some(source) = &manifest.description {
        source.matches_request(request)?;
    }
    match manifest.status {
        CollectionStatus::Complete => {
            let source = manifest.description.as_ref().ok_or_else(|| {
                locate_error!(CollectionStop::InvalidPage.error(), "fleet.capture.completed_description_present")
            })?;
            if history_window(request).is_some() && !source.observation.can_advance_history_window() {
                return Ok(Action::Retry);
            }
            Ok(Action::Complete)
        }
        CollectionStatus::Incomplete(CollectionStop::RetentionGap) => {
            // A delayed sample tail cannot prove that the beginning of a window was lost.
            if request.collection() == TelemetryCollection::ResourceHistory {
                let stop = manifest
                    .description
                    .as_ref()
                    .and_then(|source| source.observation.sample_history())
                    .and_then(|history| history.coverage_stop());
                if stop != Some(CollectionStop::RetentionGap) {
                    return Err(locate_error!(CollectionStop::InvalidPage.error()));
                }
            }
            Ok(Action::NativeRetention)
        }
        CollectionStatus::Incomplete(_) => Ok(Action::Retry),
    }
}

fn record_gap(
    job: &Job,
    range: &TelemetryRange,
    reason: FleetGapReason,
    capture: &CaptureIdentity,
    now: DateTime<Utc>,
) -> Result<FleetGap> {
    let range = range.canonical()?;
    let id = digest(&serde_json::to_vec(&(&job.key, &range, reason)).map_err(|_| locate_error!(state_failed()))?);
    Ok(FleetGap {
        id,
        target: job.target.clone(),
        connection: job.connection.clone(),
        schedule: job.schedule.id.clone(),
        range,
        reason,
        recorded_at: now.to_rfc3339(),
        capture: Some(capture.clone()),
    })
}
