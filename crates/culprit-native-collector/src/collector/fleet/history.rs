//! A scan owns the discovery cursor and the one interval currently being processed.
//! Each dispatch gets a new admission. No database connection survives a step.
mod capture;
mod definitions;
mod failing;
mod missed;
mod reconciliations;
mod recorded;
mod slow;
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
use culprit_core::telemetry::{NativeRange, ScheduledCollection};
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    CollectionStatus, CollectionStop, CollectionTarget, FleetCollectionEvent, FleetGapReason, FleetWork,
    SourceWorkState, TelemetryRange,
    collector_fleet::{IntervalDiscoveryPage, IntervalDiscoveryRequest},
};
pub(super) use failing::Failing;
pub(super) use missed::Reach;
pub(super) use reconciliations::Reconciliations;
pub(super) use recorded::Recorded;
use serde::{Deserialize, Serialize};
pub(super) use slow::SlowBodies;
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
    aim: Aim,
    began: DateTime<Utc>,
    page: Option<IntervalDiscoveryPage>,
    next: usize,
    stage: Stage,
}

/// Which intervals a scan looks for.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
#[serde(rename_all = "kebab-case")]
enum Aim {
    /// The ones of the schedule.
    Window,
    /// The ones that closed while nothing was read. Only this scan says how far the catch-up is.
    Missed,
    /// One that failed and has left the window.
    Failed,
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

impl Policy {
    fn ago(&self, seconds: u32) -> DateTime<Utc> {
        self.now - TimeDelta::seconds(i64::from(seconds))
    }
}

impl Scan {
    fn new(job: &Job, policy: &Policy) -> Self {
        Self::over(job, policy, policy.ago(policy.lookback_seconds), policy.ago(policy.until_age_seconds))
    }

    fn late(job: &Job, policy: &Policy, aim: Aim, (from, until): (DateTime<Utc>, DateTime<Utc>)) -> Self {
        Self { aim, ..Self::over(job, policy, from, until) }
    }

    fn is_late(&self) -> bool {
        self.aim != Aim::Window
    }

    fn over(job: &Job, policy: &Policy, from: DateTime<Utc>, until: DateTime<Utc>) -> Self {
        Self {
            request: IntervalDiscoveryRequest {
                from: from.to_rfc3339(),
                until: until.to_rfc3339(),
                cursor: None,
                limit: DISCOVERY_PAGE_ROWS.min(job.schedule.budget.page_rows),
                budget: job.schedule.budget.clone(),
            },
            aim: Aim::Window,
            began: policy.now,
            page: None,
            next: 0,
            stage: Stage::Ready,
        }
    }

    fn validate(&self, job: &Job, target: Option<&CollectionTarget>, policy: &Policy) -> Result<()> {
        self.request.validate()?;
        let (from, until) = self.request.bounds()?;
        let window = TimeDelta::seconds(i64::from(policy.lookback_seconds - policy.until_age_seconds));
        // A scan that began before the window grew ends with the window it has.
        let fits = until - from <= if self.is_late() { missed::LONGEST_CATCH_UP } else { window };
        if self.request.budget != job.schedule.budget
            || self.request.limit != DISCOVERY_PAGE_ROWS.min(job.schedule.budget.page_rows)
            || !fits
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
        let Some(newest) = self.page.as_ref().and_then(|page| page.intervals.last()) else {
            // A list that never came is out of date by now. The database may also refuse the long one of late intervals,
            // and the current window doesn't wait for it.
            return Ok(self.page.is_none() && now - self.began >= FOUND_IS_READ_AFTER);
        };
        // A missed hour has twelve minutes. Leaving it earlier would keep its counters and never come back for the rest.
        if self.is_late() && matches!(self.stage, Stage::Definitions(_)) {
            return Ok(false);
        }
        // The newest interval's own turn ends before the next one closes, and only its last capture may be left. One that
        // keeps failing is set aside, which ends its turn too.
        if !self.is_late()
            && self.request.cursor.is_none()
            && self.next == 0
            && (matches!(self.stage, Stage::Definitions(_)) || now - self.began >= FOUND_IS_READ_AFTER)
        {
            return Ok(false);
        }
        let end = parse_time(&newest.until)?;
        let length = end - parse_time(&newest.from)?;
        // What was missed makes way for short intervals too, but not for each of them.
        if length < SHORTEST_NEWEST_FIRST && (!self.is_late() || now - self.began < FOUND_IS_READ_AFTER) {
            return Ok(false);
        }
        let closed_by = |at: DateTime<Utc>| (at - end).num_seconds().div_euclid(length.num_seconds());
        Ok(closed_by(now) > closed_by(self.began))
    }

    /// Every interval that had closed by then was on this list. The clock of the server decides which ones have.
    fn looked_until(&self) -> Result<DateTime<Utc>> {
        let Some(page) = &self.page else { return Err(locate_error!(state_failed())) };
        Ok(parse_time(&page.observed_at)?.min(self.began))
    }

    /// Whether the counters and top queries of the whole current window were read, although the rest wasn't. What was set
    /// aside comes back by itself.
    fn is_read(&self, recent: &Reconciliations, failing: &Failing) -> Result<bool> {
        let Some(page) = self.page.as_ref().filter(|page| page.next_cursor.is_none()) else { return Ok(false) };
        if self.is_late() || self.request.cursor.is_some() {
            return Ok(false);
        }
        for interval in &page.intervals {
            let range = page.partition.captured_interval(&page.database, &page.source, interval)?;
            if !recent.knows(&range)? && !failing.is_set_aside(interval) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Where the page has the interval whose turn it is. The current window serves the latest closed hour first. Explicit
    /// backfill and missed hours advance oldest first.
    fn position(&self, lane: HistoryLane) -> Option<usize> {
        let after = self.page.as_ref()?.intervals.len().checked_sub(self.next + 1)?;
        Some(if lane == HistoryLane::Current && !self.is_late() { after } else { self.next })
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
    let now = policy.now;
    let mut result = take_step(backend, journal, storage, job, cancellation, checkpoint, policy).await?;
    // A schedule with a second lane has two memories and one metric. Its current hours are what people wait for.
    result.event.resting_definitions = (job.lane == HistoryLane::Current).then(|| checkpoint.slow.resting(now));
    Ok(result)
}

async fn take_step(
    backend: &AdmittedBackend<'_>,
    journal: &FleetJournal,
    storage: &mut CaptureStorage<'_, NativeRange>,
    job: &Job,
    cancellation: &CancellationToken,
    checkpoint: &mut Checkpoint,
    policy: Policy,
) -> Result<WorkResult> {
    job.subject.require_database()?;
    let mut gap = None;
    if checkpoint.history.is_none() {
        checkpoint.history = Some(match checkpoint.take_late(job, &policy)? {
            Some(late) => late,
            None => {
                gap = look_back(journal, storage, job, checkpoint, &policy).await?;
                Scan::new(job, &policy)
            }
        });
        journal.save(&job.key, checkpoint).await?;
    }
    let mut scan = checkpoint.history.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
    scan.validate(job, checkpoint.target.as_ref(), &policy)?;
    if job.lane == HistoryLane::Current && scan.is_outdated(policy.now)? {
        if scan.is_read(&checkpoint.recent, &checkpoint.failing)? {
            let until = scan.looked_until()?;
            checkpoint.covers(until);
        }
        gap = look_back(journal, storage, job, checkpoint, &policy).await?;
        // Definitions that were read stay in the cache, and an interval that is not finished gets another turn.
        checkpoint.history = Some(Scan::new(job, &policy));
        journal.queue_definitions(&job.key, checkpoint, Vec::new()).await?;
        scan = checkpoint.history.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
    }
    if let Some(request) = scan.next_discovery() {
        let mut result = if cancellation.is_cancelled() {
            metadata_failure(
                job,
                FleetWork::DiscoverIntervals,
                FleetMetadataFailure::not_started(CollectionStop::Cancelled.error()),
            )?
        } else {
            discover(backend, journal, storage, job, checkpoint, &policy, request).await?
        };
        result.event.gap = gap.or(result.event.gap);
        return Ok(result);
    }
    let page = scan.page.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
    let position = scan.position(job.lane).ok_or_else(|| locate_error!(state_failed()))?;
    let interval = &page.intervals[position];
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
        let scope = page.partition.captured_interval(&page.database, &page.source, interval)?.scope_id;
        return definitions::step(backend, journal, job, checkpoint, interval.clone(), &scope, policy.now).await;
    }
    // What this scan reads after this interval. One that keeps failing has had its turn.
    let older = if job.lane == HistoryLane::Current && !scan.is_late() { &page.intervals[..position] } else { &[] };
    let older = older.iter().filter(|older| !checkpoint.failing.waits(older, policy.now));
    let current = capture::Interval::new(page, interval, older, &policy)?;
    current.collect(backend, journal, storage, job, cancellation, checkpoint).await
}

/// Whatever closed before the current window and wasn't read is late from now on. What is too old for that is recorded.
async fn look_back(
    journal: &FleetJournal,
    storage: &CaptureStorage<'_, NativeRange>,
    job: &Job,
    checkpoint: &mut Checkpoint,
    policy: &Policy,
) -> Result<Option<TelemetryRange>> {
    let window = policy.ago(policy.lookback_seconds);
    let mut given_up = None;
    let oldest = match job.lane {
        HistoryLane::Backfill => window,
        HistoryLane::Current if goes_back(job) => {
            // A window can reach further back than the catch-up. What is in it still has its turns there.
            let oldest = window.min(policy.now - missed::LONGEST_CATCH_UP);
            if let Some(lost) = checkpoint.reach.extend(window, oldest) {
                if let TelemetryRange::TimeWindow { until, .. } = &lost {
                    checkpoint.recorded.begins(parse_time(until)?);
                }
                let gap = work::record_gap(job, &lost, FleetGapReason::BackfillLimit, None, policy.now)?;
                journal.save_progress(&job.key, checkpoint, [gap]).await?;
                given_up = Some(lost);
            }
            oldest
        }
        // The other lane reads what has left this window.
        HistoryLane::Current => {
            while let Some(range) = checkpoint.failing.expired(Some(window))? {
                checkpoint.failing.forget(&range);
            }
            return Ok(None);
        }
    };
    let failed = give_up(journal, storage, job, checkpoint, Some(oldest), policy.now).await?;
    Ok(given_up.or(failed))
}

/// Ends the tries of every interval that closed by `oldest`, and of the oldest ones when there are too many. Records
/// those that were never read, and returns the first of them.
async fn give_up(
    journal: &FleetJournal,
    storage: &CaptureStorage<'_, NativeRange>,
    job: &Job,
    checkpoint: &mut Checkpoint,
    oldest: Option<DateTime<Utc>>,
    now: DateTime<Utc>,
) -> Result<Option<TelemetryRange>> {
    let mut first = None;
    while let Some(expired) = checkpoint.failing.expired(oldest)? {
        // With counters in the archive it's no gap, although its last capture failed.
        let was_read = match storage.captured(&expired).await {
            Ok(was_read) => was_read,
            // The next look back asks again. Only a full list can't wait for that.
            Err(_) if !checkpoint.failing.is_over_limit() => break,
            Err(_) => false,
        };
        checkpoint.failing.forget(&expired);
        let lost = (!was_read).then_some(expired.range);
        let gap = lost.as_ref().map(|lost| work::record_gap(job, lost, FleetGapReason::ReadFailed, None, now));
        journal.save_progress(&job.key, checkpoint, gap.transpose()?).await?;
        first = first.or(lost);
    }
    Ok(first)
}

/// Whether the current lane also reads what has left its window. A schedule that looks back further has a second lane
/// for that.
fn goes_back(job: &Job) -> bool {
    job.lane == HistoryLane::Current
        && matches!(job.schedule.collection,
            ScheduledCollection::QueryHistory { lookback_seconds, reconcile_seconds } if lookback_seconds == reconcile_seconds)
}

async fn discover(
    backend: &AdmittedBackend<'_>,
    journal: &FleetJournal,
    storage: &CaptureStorage<'_, NativeRange>,
    job: &Job,
    checkpoint: &mut Checkpoint,
    policy: &Policy,
    request: IntervalDiscoveryRequest,
) -> Result<WorkResult> {
    let page = match backend.discover(&job.connection, &request).await {
        Ok(page) => page,
        Err(failure) => {
            let failed = metadata_failure(job, FleetWork::DiscoverIntervals, failure)?;
            return end_refused_list(journal, job, checkpoint, &request, failed).await;
        }
    };
    // The host hands out a page only after its source has settled, and otherwise fails.
    let ended = SourceWorkState::Quiescent;
    let scan = checkpoint.history.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
    if !scan.accepts(&page, &request) {
        let error = locate_error!(CollectionStop::InvalidPage.error());
        let failed = work::failure(job, FleetWork::DiscoverIntervals, error, ended)?;
        return end_refused_list(journal, job, checkpoint, &request, failed).await;
    }
    let (aim, began) = (scan.aim, scan.began);
    match checkpoint.pin_target(&CollectionTarget::Database(page.database.clone())) {
        Ok(None) => {}
        Ok(Some(other)) => return work::changed(job, FleetWork::DiscoverIntervals, other, None, ended),
        Err(error) => return work::failure(job, FleetWork::DiscoverIntervals, error, ended),
    }
    let is_empty = request.cursor.is_none() && page.intervals.is_empty();
    // Otherwise the other lane reads what this one misses.
    let mut hole = None;
    if goes_back(job) {
        if request.cursor.is_none() {
            checkpoint.recorded.looks(&page)?;
        }
        checkpoint.recorded.add(&page)?;
        hole = checkpoint.recorded.take_hole(&checkpoint.reach);
    }
    let mut vanished = None;
    if aim == Aim::Failed
        && is_empty
        && let Some(deleted) = checkpoint.failing.between(request.bounds()?)?
    {
        match storage.captured(&deleted).await {
            Ok(was_read) => {
                checkpoint.failing.forget(&deleted);
                vanished = (!was_read).then_some(deleted.range);
            }
            // Whether it's a gap is open until the archive answers, so this was one more try.
            Err(_) => checkpoint.failing.put_off(&deleted, policy.now),
        }
    }
    checkpoint.history = Some(Scan { request, aim, began, page: Some(page), next: 0, stage: Stage::Ready });
    let more = pass_waiting(checkpoint, job.lane, policy.now)?;
    let mut result = metadata_result(job, FleetWork::DiscoverIntervals, more);
    let vanished = vanished.map(|range| (range, FleetGapReason::NativeRetention));
    let lost: Vec<_> = vanished.into_iter().chain(hole).collect();
    let gaps = lost.iter().map(|(range, reason)| work::record_gap(job, range, *reason, None, policy.now));
    let gaps = gaps.collect::<Result<Vec<_>>>()?;
    journal.save_progress(&job.key, checkpoint, gaps).await?;
    result.event.gap = lost.into_iter().next().map(|(range, _)| range);
    Ok(result)
}

/// A source that no longer knows its place in a list, for example after a failover, refuses it each time. So the scan
/// ends, and the next one asks from the start.
async fn end_refused_list(
    journal: &FleetJournal,
    job: &Job,
    checkpoint: &mut Checkpoint,
    request: &IntervalDiscoveryRequest,
    failed: WorkResult,
) -> Result<WorkResult> {
    let refused = CollectionStatus::Incomplete(CollectionStop::SourceChanged);
    let unusable = CollectionStatus::Incomplete(CollectionStop::InvalidPage);
    if request.cursor.is_some() && (failed.event.status == refused || failed.event.status == unusable) {
        checkpoint.history = None;
        journal.save(&job.key, checkpoint).await?;
    }
    Ok(failed)
}

impl Checkpoint {
    /// What closed before the current window and has its turn now.
    fn take_late(&mut self, job: &Job, policy: &Policy) -> Result<Option<Scan>> {
        if !goes_back(job) {
            return Ok(None);
        }
        if let Some(missed) = self.reach.take_due() {
            return Ok(Some(Scan::late(job, policy, Aim::Missed, missed)));
        }
        let failed = self.failing.take_due(policy.now, policy.ago(policy.lookback_seconds))?;
        Ok(failed.map(|bounds| Scan::late(job, policy, Aim::Failed, bounds)))
    }

    /// The current window was read as it was at this time. Returns whether earlier intervals wait.
    fn covers(&mut self, until: DateTime<Utc>) -> bool {
        self.failing.may_go_on();
        self.reach.covers(until)
    }

    /// Returns whether there is something else to read.
    fn finish(&mut self, scan: &Scan) -> Result<bool> {
        match scan.aim {
            Aim::Window => return Ok(self.covers(scan.looked_until()?)),
            Aim::Missed => self.reach.has_caught_up(),
            Aim::Failed => {}
        }
        Ok(false)
    }
}

/// The turn of the current interval is over. Returns whether there is something else to read.
fn advance(checkpoint: &mut Checkpoint, lane: HistoryLane, now: DateTime<Utc>) -> Result<bool> {
    leave(checkpoint)?;
    pass_waiting(checkpoint, lane, now)
}

fn leave(checkpoint: &mut Checkpoint) -> Result<()> {
    let scan = checkpoint.history.as_mut().ok_or_else(|| locate_error!(state_failed()))?;
    let page = scan.page.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
    let left = page.intervals.get(scan.next).ok_or_else(|| locate_error!(state_failed()))?;
    if scan.aim == Aim::Missed {
        checkpoint.reach.caught_up(&left.until)?;
    }
    scan.next += 1;
    scan.stage = Stage::Ready;
    Ok(())
}

/// Goes on to the next interval that may be read now. A scan without one ends here, also when its source had nothing.
/// Otherwise the same question about the same time would be asked for good.
fn pass_waiting(checkpoint: &mut Checkpoint, lane: HistoryLane, now: DateTime<Utc>) -> Result<bool> {
    loop {
        let scan = checkpoint.history.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
        let page = scan.page.as_ref().ok_or_else(|| locate_error!(state_failed()))?;
        match scan.position(lane) {
            Some(position) if !checkpoint.failing.waits(&page.intervals[position], now) => return Ok(true),
            Some(_) => leave(checkpoint)?,
            None if page.next_cursor.is_some() => return Ok(true),
            None => {
                let scan = checkpoint.history.take().ok_or_else(|| locate_error!(state_failed()))?;
                return checkpoint.finish(&scan);
            }
        }
    }
}

fn metadata_failure(job: &Job, work: FleetWork, failure: FleetMetadataFailure) -> Result<WorkResult> {
    work::failure_for(job.into(), work, failure.error, None, failure.source_work)
}

fn metadata_result(job: &Job, work: FleetWork, more: bool) -> WorkResult {
    WorkResult {
        cost: Default::default(),
        passed: vec![],
        source: None,
        event: FleetCollectionEvent {
            target: job.target.clone(),
            connection: job.connection.clone(),
            schedule: job.schedule.id.clone(),
            work,
            status: CollectionStatus::Complete,
            native_coverage: None,
            unavailable_sources: vec![],
            untracked_sessions: None,
            resting_definitions: None,
            capture: None,
            error_code: None,
            diagnostic: None,
            next_allowed_seconds: None,
            gap: None,
            refused_followup: None,
            followup_delay_ms: None,
            times: Default::default(),
        },
        outcome: if work == FleetWork::SkipCommitted {
            Outcome::Skipped { more }
        } else if more {
            Outcome::More
        } else {
            Outcome::Complete
        },
        refused: None,
        needs_recovery: false,
        changed: None,
        doubt: None,
    }
}

#[cfg(test)]
mod tests;
