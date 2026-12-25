//! Rolling history catches up in bounded windows. Clock rollback cannot move a confirmed checkpoint backwards.

use super::{
    admission_state::state_failed,
    work::{Checkpoint, parse_time},
};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_core::telemetry::*;
use culprit_model::Result;
use culprit_model::error_detail::CollectionStop;
use culprit_model::locate_error;
use culprit_protocol::{CollectionSubject, TelemetryRange, collector_fleet::MAX_HISTORY_LOOKBACK_SECONDS};

// Resource DMVs publish completed samples asynchronously. A new request should end behind
// the live edge. Native availability and the saved request still decide completeness and retries.
const RESOURCE_PUBLICATION_MARGIN: TimeDelta = TimeDelta::seconds(60);
// Wait for buffered events to reach the reader before advancing the cursor.
const EVENT_PUBLICATION_MARGIN: TimeDelta = TimeDelta::seconds(10);

pub(super) fn request(
    schedule: &FleetSchedule,
    subject: &CollectionSubject,
    checkpoint: &Checkpoint,
    now: DateTime<Utc>,
) -> Result<(CollectionRequest, Option<TelemetryRange>)> {
    if let Some(request) = &checkpoint.pending {
        request.validate()?;
        if request.collection() != schedule.collection.collection()
            || request.budget != schedule.budget
            || &request.subject != subject
        {
            return Err(locate_error!(state_failed()));
        }
        match &schedule.collection {
            ScheduledCollection::ResourceHistory { window_seconds, overlap_seconds }
            | ScheduledCollection::DeadlockHistory { window_seconds, overlap_seconds } => {
                let (from, until) = request.bounds()?;
                if until - from > TimeDelta::seconds(i64::from(window_seconds + overlap_seconds)) {
                    return Err(locate_error!(state_failed()));
                }
            }
            _ => {}
        }
        return Ok((request.clone(), checkpoint.pending_gap.clone()));
    }
    let mut gap = None;
    let selection = match &schedule.collection {
        ScheduledCollection::Activity { .. } => CollectionSelection::plain_activity(),
        ScheduledCollection::Snapshot { dataset } => match &checkpoint.catalog {
            Some(position) => CollectionSelection::continued_snapshot(*dataset, position.after.clone()),
            None => CollectionSelection::plain_snapshot(*dataset),
        },
        ScheduledCollection::ResourceHistory { window_seconds, overlap_seconds }
        | ScheduledCollection::DeadlockHistory { window_seconds, overlap_seconds } => {
            let window = TimeDelta::seconds(i64::from(*window_seconds));
            let overlap = TimeDelta::seconds(i64::from(*overlap_seconds));
            let mut oldest = now - TimeDelta::seconds(i64::from(MAX_HISTORY_LOOKBACK_SECONDS));
            let end = match schedule.collection {
                ScheduledCollection::ResourceHistory { .. } => now - RESOURCE_PUBLICATION_MARGIN,
                ScheduledCollection::DeadlockHistory { .. } => now - EVENT_PUBLICATION_MARGIN,
                _ => now,
            };
            if let Some(retained) = &checkpoint.retained
                && let Some(survives) = retained.survives(now)?
                // A history that only just began has nothing to read yet.
                && survives + overlap < end
            {
                oldest = oldest.max(survives);
            }
            let mut boundary = checkpoint.last_until.as_deref().map(parse_time).transpose()?.unwrap_or(end - window);
            if boundary < oldest {
                gap = Some(TelemetryRange::TimeWindow { from: boundary.to_rfc3339(), until: oldest.to_rfc3339() });
            }
            boundary = boundary.max(oldest + overlap);
            if boundary >= end {
                // What was read stays read, so the next window waits until the clock has passed it again.
                return Err(locate_error!(CollectionStop::SourceNotReady.error(), "fleet.window.clock_moved_back"));
            }
            let from = (boundary - overlap).to_rfc3339();
            let until = (boundary + window).min(end).to_rfc3339();
            if matches!(schedule.collection, ScheduledCollection::ResourceHistory { .. }) {
                CollectionSelection::ResourceHistory { from, until }
            } else {
                CollectionSelection::DeadlockHistory { from, until, after: checkpoint.events.clone() }
            }
        }
        ScheduledCollection::QueryHistory { .. } => return Err(locate_error!(state_failed())),
    };
    let request = CollectionRequest { subject: subject.clone(), selection, budget: schedule.budget.clone() };
    request.validate()?;
    Ok((request, gap))
}

#[cfg(test)]
mod tests;
