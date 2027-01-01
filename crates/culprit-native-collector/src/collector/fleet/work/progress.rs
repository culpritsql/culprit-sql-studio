//! Decide progress from the exact journaled request and a settled scheduled capture.
//! Query history has its own discovery cursor and interval receipts.

use super::{CaptureResult, Checkpoint, Job, OtherDatabase, Outcome, Retained, parse_time, state_failed};
use chrono::{DateTime, Utc};
use culprit_core::telemetry::{CollectionManifest, CollectionRequest, CollectionSelection, TelemetryCollection};
use culprit_model::{
    CaptureIdentity, Error, Result, error::ErrorDiagnostic, error_detail::CollectionStop, locate_error, plan::digest,
};
use culprit_protocol::{CollectionStatus, FleetGap, FleetGapReason, TelemetryRange};

pub(super) struct Progress {
    pub(super) next: Checkpoint,
    /// Everything that this step gave up, as one range. The journal keeps the causes apart.
    pub(super) event_gap: Option<TelemetryRange>,
    pub(super) durable_gaps: Vec<FleetGap>,
    /// Set when the window had expired before this capture could read it.
    pub(super) expired: Option<Outcome>,
    has_large_list: bool,
}

impl Progress {
    pub(super) fn on_complete(&self) -> Outcome {
        // Even a complete artifact can be a bounded prefix of the requested window.
        match (&self.next.pending, self.has_large_list) {
            (Some(_), _) => Outcome::ReadFailed,
            (None, true) => Outcome::LargeList,
            (None, false) => Outcome::Complete,
        }
    }
}

/// A longer list costs its server too much to be read several times a day.
const LARGE_LIST_ROWS: u32 = 10_000;

/// Whether the source has a long list. One that ended before its last table took as long as a read may, so it counts too.
fn has_large_list(manifest: &CollectionManifest) -> bool {
    let snapshot = manifest.description.as_ref().and_then(|source| source.observation.snapshot());
    snapshot.filter(|snapshot| snapshot.dataset.is_catalog()).is_some_and(|list| {
        list.records > LARGE_LIST_ROWS || list.sources.iter().any(|source| source.cut_message().is_some())
    })
}

#[derive(Debug)]
pub(super) enum Refusal {
    /// A rejected response leaves the pending write intact and can be reported as a failed capture.
    Capture(Error),
    /// Only this database waits, because its progress belongs to another one.
    OtherDatabase(Box<OtherDatabase>),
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
    /// A source that refused a read for its load, or that doesn't have what it asks for, has read nothing. Neither has one
    /// on which nobody has set that up yet. So the window isn't bound to that request, and the next one also covers the
    /// time since then. Says whether there was such a window.
    pub(super) fn reopen_window(&mut self) -> bool {
        let is_window = self.pending.as_ref().is_some_and(|request| history_window(request).is_some());
        if is_window {
            (self.pending, self.pending_gap) = (None, None);
        }
        is_window
    }

    pub(super) fn after_capture(
        mut self,
        job: &Job,
        capture: &CaptureResult,
        now: DateTime<Utc>,
    ) -> std::result::Result<Progress, Refusal> {
        let manifest = &capture.manifest;
        let request = self.pending.clone().ok_or_else(|| Refusal::Checkpoint(locate_error!(state_failed())))?;
        let action = admit(&request, manifest).map_err(Refusal::Capture)?;
        if let Some(source) = &manifest.description
            && let Some(other) = self.pin_target(&source.target).map_err(Refusal::Capture)?
        {
            return Err(Refusal::OtherDatabase(Box::new(other)));
        }
        let is_refused = matches!(
            manifest.status,
            CollectionStatus::Incomplete(CollectionStop::Pressure | CollectionStop::PressureUnavailable)
        ) || capture
            .diagnostic
            .as_deref()
            .is_some_and(|diagnostic| diagnostic.is_not_offered() || diagnostic.not_set_up().is_some());
        if is_refused && self.reopen_window() {
            return Ok(Progress {
                next: self,
                event_gap: None,
                durable_gaps: vec![],
                expired: None,
                has_large_list: false,
            });
        }
        let gap = |range: &TelemetryRange, reason| {
            record_gap(job, range, reason, Some(&manifest.capture), now).map_err(Refusal::Checkpoint)
        };
        let after_expiry = self.retained.as_ref().is_some_and(|before| before.expired.is_some());
        let mut durable_gaps = Vec::new();
        let mut event_gap = self.pending_gap.clone();
        if let Some(range) = &event_gap {
            let reason = if after_expiry { FleetGapReason::NativeRetention } else { FleetGapReason::BackfillLimit };
            durable_gaps.push(gap(range, reason)?);
        }
        let mut expired = None;
        if action != Action::Retry {
            if let Some((from, until)) = history_window(&request) {
                let expired_at = (action == Action::NativeRetention).then_some(now);
                let history = manifest.description.as_ref().and_then(|source| source.observation.sample_history());
                let retained = history
                    .map(|history| Retained::answered(history, self.retained.as_ref(), expired_at))
                    .transpose()
                    .map_err(Refusal::Capture)?
                    .flatten();
                let events = manifest.description.as_ref().and_then(|source| source.observation.events());
                // A source of events answers and says in the same answer from when on it had them.
                let begins = match events {
                    Some(events) => events.retained_from.as_deref(),
                    None => retained.as_ref().map(|retained| retained.begins.as_str()),
                };
                // A gap is on the same clock as the events beside it.
                let (from, end) = events.map_or((from, until), |events| (&events.from, &events.until));
                let mut read_until = until.to_owned();
                if action == Action::NativeRetention || events.is_some() && begins.is_some() {
                    // An event can reach its source late. So a part that was read before may still have lost some.
                    let read = if events.is_some() { None } else { self.last_until.as_deref() };
                    let (start, end) = lost(from, end, read, begins).map_err(Refusal::Checkpoint)?;
                    let end = end.to_rfc3339();
                    if start.to_rfc3339() != end {
                        let part = |from| TelemetryRange::TimeWindow { from, until: end.clone() };
                        durable_gaps.push(gap(&part(start.to_rfc3339()), FleetGapReason::NativeRetention)?);
                        event_gap = Some(part(match event_gap {
                            Some(TelemetryRange::TimeWindow { from: skipped, .. }) => skipped,
                            _ => start.to_rfc3339(),
                        }));
                    }
                    if action == Action::NativeRetention {
                        read_until = end;
                        // What survives expires too, so it's read soon. A second expiry in a row waits its turn.
                        expired = Some(Outcome::Expired { resume: retained.is_some() && !after_expiry });
                    }
                }
                if let Some(events) = events {
                    self.events = events.next.clone();
                    // The server can be ahead of this clock, or behind it. The next window begins at the earlier one of the two:
                    // what comes twice then is known by its ID, and nothing is left out.
                    let stopped = events.read_until.as_ref().unwrap_or(&events.until);
                    let stopped = parse_time(stopped).map_err(Refusal::Capture)?;
                    let asked = parse_time(until).map_err(Refusal::Checkpoint)?;
                    read_until = self.furthest(stopped.min(asked)).map_err(Refusal::Capture)?;
                }
                self.last_until = Some(read_until);
                self.retained = retained;
            }
            self.pending = None;
            self.pending_gap = None;
        }
        Ok(Progress { next: self, event_gap, durable_gaps, expired, has_large_list: has_large_list(manifest) })
    }

    /// A window begins before the end of the last one, so a read that stopped early can end before it too.
    fn furthest(&self, mut read_until: DateTime<Utc>) -> Result<String> {
        if let Some(before) = &self.last_until {
            read_until = read_until.max(parse_time(before)?);
        }
        Ok(read_until.to_rfc3339())
    }
}

/// The part of an expired window that nobody read: from the end of the last read to where the source's history begins.
/// When the source doesn't say where that is, the rest of the window is lost.
fn lost(
    from: &str,
    until: &str,
    read_until: Option<&str>,
    begins: Option<&str>,
) -> Result<(DateTime<Utc>, DateTime<Utc>)> {
    let mut start = parse_time(from)?;
    if let Some(read_until) = read_until {
        start = start.max(parse_time(read_until)?);
    }
    let mut end = parse_time(until)?;
    if let Some(begins) = begins {
        end = end.min(parse_time(begins)?);
    }
    Ok((start, end.max(start)))
}

fn history_window(request: &CollectionRequest) -> Option<(&str, &str)> {
    match &request.selection {
        CollectionSelection::ResourceHistory { from, until }
        | CollectionSelection::DeadlockHistory { from, until, .. } => Some((from, until)),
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

pub(in crate::collector::fleet) fn record_gap(
    job: &Job,
    range: &TelemetryRange,
    reason: FleetGapReason,
    capture: Option<&CaptureIdentity>,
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
        capture: capture.cloned(),
    })
}
