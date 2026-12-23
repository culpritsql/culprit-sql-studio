//! A scan owns the discovery cursor and the one interval currently being processed.
//! Each dispatch gets a new admission. No database connection survives a step.
mod capture;
mod definitions;
mod reconciliations;
mod turn;

use super::{
    FleetMetadataFailure,
    admission::AdmittedBackend,
    admission_state::{NextBatch, state_failed},
    journal::FleetJournal,
    schedule::Job,
    scheduler::{HistoryLane, Outcome},
    storage::CaptureStorage,
    work::{self, Checkpoint, WorkResult, parse_time},
};
use chrono::{DateTime, TimeDelta, Utc};
use culprit_core::telemetry::NativeRange;
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    CollectionStatus, CollectionStop, CollectionTarget, FleetCollectionEvent, FleetWork,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
};
pub(super) use reconciliations::Reconciliations;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;

const DISCOVERY_PAGE_ROWS: u32 = 8;
/// Shorter intervals can close faster than they are read. Always starting from the newest would lose the older ones.
const SHORTEST_NEWEST_FIRST: TimeDelta = TimeDelta::minutes(30);
/// A full pool gives a database few turns. If each of them found a newer interval first, none would read one.
const FOUND_IS_READ_AFTER: TimeDelta = TimeDelta::minutes(30);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Scan {
    request: IntervalDiscoveryRequest,
    page: Option<IntervalDiscoveryPage>,
    next: usize,
    stage: Stage,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
enum Stage {
    #[default]
    Ready,
    // If a backfill process stops between outbox commit and queue commit, that
    // counter-only receipt cannot suppress rebuilding the definition queue.
    Capturing,
    Definitions(Box<definitions::Pending>),
}

pub(super) struct Policy {
    pub now: DateTime<Utc>,
    pub lookback_seconds: u32,
    pub until_age_seconds: u32,
    pub reconcile_seconds: u32,
}

impl Scan {
    fn new(job: &Job, policy: &Policy) -> Self {
        Self {
            request: IntervalDiscoveryRequest {
                from: (policy.now - TimeDelta::seconds(i64::from(policy.lookback_seconds))).to_rfc3339(),
                until: (policy.now - TimeDelta::seconds(i64::from(policy.until_age_seconds))).to_rfc3339(),
                cursor: None,
                limit: DISCOVERY_PAGE_ROWS.min(job.schedule.budget.page_rows),
                budget: job.schedule.budget.clone(),
            },
            page: None,
            next: 0,
            stage: Stage::Ready,
        }
    }

    fn validate(&self, job: &Job, target: Option<&CollectionTarget>, policy: &Policy) -> Result<()> {
        self.request.validate()?;
        let (from, until) = self.request.bounds()?;
        if self.request.budget != job.schedule.budget
            || self.request.limit != DISCOVERY_PAGE_ROWS.min(job.schedule.budget.page_rows)
            || until - from != TimeDelta::seconds(i64::from(policy.lookback_seconds - policy.until_age_seconds))
        {
            return Err(locate_error!(state_failed()));
        }
        let Some(page) = &self.page else {
            return if self.next == 0 && self.request.cursor.is_none() && matches!(self.stage, Stage::Ready) {
                Ok(())
            } else {
                Err(locate_error!(state_failed()))
            };
        };
        let target = target.ok_or_else(|| locate_error!(state_failed()))?;
        // A renamed database is still the same one.
        if target.database().is_none_or(|database| !database.same_telemetry_resource(&page.database))
            || !page.matches_request(&self.request)
            || self.next > page.intervals.len()
            || (self.next == page.intervals.len()
                && (page.next_cursor.is_none() || !matches!(self.stage, Stage::Ready)))
        {
            return Err(locate_error!(state_failed()));
        }
        if let Stage::Definitions(pending) = &self.stage {
            pending.validate(target)?;
        }
        Ok(())
    }

    /// Whether an interval has closed since this scan looked for them. Both times are this machine's, so a source that
    /// has nothing new is asked once.
    fn is_outdated(&self, now: DateTime<Utc>) -> Result<bool> {
        let Some(newest) = self.page.as_ref().and_then(|page| page.intervals.last()) else { return Ok(false) };
        let looked_at = parse_time(&self.request.until)?;
        // The newest interval's own turn ends before the next one closes, and only its last capture may be left.
        if self.request.cursor.is_none()
            && self.next == 0
            && (matches!(self.stage, Stage::Definitions(_)) || now - looked_at >= FOUND_IS_READ_AFTER)
        {
            return Ok(false);
        }
        let end = parse_time(&newest.until)?;
        let length = end - parse_time(&newest.from)?;
        if length < SHORTEST_NEWEST_FIRST {
            return Ok(false);
        }
        let closed_by = |at: DateTime<Utc>| (at - end).num_seconds().div_euclid(length.num_seconds());
        Ok(closed_by(now) > closed_by(looked_at))
    }

    fn next_discovery(&self) -> Option<IntervalDiscoveryRequest> {
        match &self.page {
            None => Some(self.request.clone()),
            Some(page) if self.next == page.intervals.len() => {
                Some(IntervalDiscoveryRequest { cursor: page.next_cursor.clone(), ..self.request.clone() })
            }
            _ => None,
        }
    }

    fn accepts(&self, page: &IntervalDiscoveryPage, request: &IntervalDiscoveryRequest) -> bool {
        page.matches_request(request)
            && self.page.as_ref().is_none_or(|previous| {
                previous.source == page.source
                    && previous.partition == page.partition
                    && previous.observed_at == page.observed_at
            })
    }
}

pub(super) async fn step(
    backend: &AdmittedBackend<'_>,
    journal: &FleetJournal,
    storage: &mut CaptureStorage<'_, NativeRange>,
    job: &Job,
    cancellation: &CancellationToken,
    checkpoint: &mut Checkpoint,
    policy: Policy,
) -> Result<WorkResult> {
    job.subject.require_database()?;
    if checkpoint.history.is_none() {
        checkpoint.history = Some(Scan::new(job, &policy));
        journal.save(&job.key, checkpoint).await?;
    }
    let mut scan = checkpoint.history.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
    scan.validate(job, checkpoint.target.as_ref(), &policy)?;
    if job.lane == HistoryLane::Current && scan.is_outdated(policy.now)? {
        // Definitions that were read stay in the cache, and an interval that is not finished gets another turn.
        checkpoint.history = Some(Scan::new(job, &policy));
        journal.queue_definitions(&job.key, checkpoint, Vec::new()).await?;
        scan = checkpoint.history.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
    }
    if let Some(request) = scan.next_discovery() {
        if cancellation.is_cancelled() {
            return metadata_failure(
                job,
                FleetWork::DiscoverIntervals,
                FleetMetadataFailure::not_started(CollectionStop::Cancelled.error()),
            );
        }
        return discover(backend, journal, job, checkpoint, request).await;
    }
    let page = scan.page.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
    // Current work serves the latest closed hour first. Explicit backfill advances oldest first.
    let (position, older) = match job.lane {
        HistoryLane::Current => {
            let position = page.intervals.len() - scan.next - 1;
            (position, &page.intervals[..position])
        }
        HistoryLane::Backfill => (scan.next, &[][..]),
    };
    let interval = page.intervals.get(position).ok_or_else(|| locate_error!(state_failed()))?;
    if let Stage::Definitions(pending) = &scan.stage
        && pending.ready(policy.now)
    {
        if cancellation.is_cancelled() {
            return metadata_failure(
                job,
                FleetWork::ReadDefinitions,
                FleetMetadataFailure::not_started(CollectionStop::Cancelled.error()),
            );
        }
        return definitions::step(backend, journal, job, checkpoint, interval.clone()).await;
    }
    let current = capture::Interval::new(page, interval, older, &policy)?;
    current.collect(backend, journal, storage, job, cancellation, checkpoint).await
}

async fn discover(
    backend: &AdmittedBackend<'_>,
    journal: &FleetJournal,
    job: &Job,
    checkpoint: &mut Checkpoint,
    request: IntervalDiscoveryRequest,
) -> Result<WorkResult> {
    let page = match backend.discover(&job.connection, &request).await {
        Ok(page) => page,
        Err(failure) => return metadata_failure(job, FleetWork::DiscoverIntervals, failure),
    };
    let scan = checkpoint.history.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
    if !scan.accepts(&page, &request) {
        return work::failure(
            job,
            FleetWork::DiscoverIntervals,
            locate_error!(CollectionStop::InvalidPage.error()),
            None,
        );
    }
    match checkpoint.pin_target(&CollectionTarget::Database(page.database.clone())) {
        Ok(None) => {}
        Ok(Some(other)) => return work::changed(job, FleetWork::DiscoverIntervals, other, None, None),
        Err(error) => return work::failure(job, FleetWork::DiscoverIntervals, error, None),
    }
    let more = !page.intervals.is_empty() || page.next_cursor.is_some();
    checkpoint.history = more.then_some(Scan { request, page: Some(page), next: 0, stage: Stage::Ready });
    journal.save(&job.key, checkpoint).await?;
    Ok(metadata_result(job, FleetWork::DiscoverIntervals, more))
}

fn advance(checkpoint: &mut Checkpoint) -> Result<bool> {
    let scan = checkpoint.history.as_mut().ok_or_else(|| locate_error!(state_failed()))?;
    let page = scan
        .page
        .as_ref()
        .filter(|page| scan.next < page.intervals.len())
        .ok_or_else(|| locate_error!(state_failed()))?;
    scan.next += 1;
    scan.stage = Stage::Ready;
    let more = scan.next < page.intervals.len() || page.next_cursor.is_some();
    if !more {
        checkpoint.history = None;
    }
    Ok(more)
}
fn metadata_failure(job: &Job, work: FleetWork, failure: FleetMetadataFailure) -> Result<WorkResult> {
    work::failure_for(job.into(), work, failure.error, None, failure.source_work)
}

fn metadata_result(job: &Job, work: FleetWork, more: bool) -> WorkResult {
    WorkResult {
        cost: Default::default(),
        source: None,
        event: FleetCollectionEvent {
            target: job.target.clone(),
            connection: job.connection.clone(),
            schedule: job.schedule.id.clone(),
            work,
            status: CollectionStatus::Complete,
            native_coverage: None,
            untracked_sessions: None,
            capture: None,
            error_code: None,
            diagnostic: None,
            next_allowed_seconds: None,
            gap: None,
            refused_followup: None,
            followup_delay_ms: None,
        },
        outcome: if work == FleetWork::SkipCommitted {
            Outcome::Skipped { more }
        } else if more {
            Outcome::More
        } else {
            Outcome::Complete
        },
        refused: None,
        changed: None,
    }
}

#[cfg(test)]
mod tests;
