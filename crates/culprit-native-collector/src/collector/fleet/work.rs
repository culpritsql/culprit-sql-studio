use super::{
    admission::{AdmittedBackend, Stages},
    admission_state::{FocusedJob, state_failed},
    history,
    journal::FleetJournal,
    schedule::{Job, recorded_cost},
    scheduler::{HistoryLane, LoadCheck, Outcome, RefusedBy},
    storage::CaptureStorage,
    windows,
};
use crate::collector::capture::{CaptureResult, ReadStage};
use chrono::{DateTime, Utc};
use culprit_collector::ending::Ending;
use culprit_core::telemetry::*;
use culprit_model::error_detail::{CollectionStop, OutboxProblem};
use culprit_model::locate_error;
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, Error, ErrorCode, ErrorDetail, Result, SourceState, StateSourceCoverage,
};
use culprit_protocol::read_metrics::ReadLoads;
use culprit_protocol::{
    ChangedDatabase, CollectionStatus, CollectionTarget, FleetCollectionEvent, FleetWork, PoolRest, SourceWorkState,
    TelemetryRange, UntrackedSessions, WorkTimes,
};
use serde::{Deserialize, Serialize};
use std::time::Duration;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

mod progress;
mod retained;
use progress::Refusal;
pub(super) use progress::record_gap;
use retained::Retained;

#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Checkpoint {
    pub(super) target: Option<CollectionTarget>,
    pub(super) last_until: Option<String>,
    pub(super) pending: Option<CollectionRequest>,
    pub(super) pending_gap: Option<TelemetryRange>,
    /// What the source last said about how far back its resource history reaches.
    pub(super) retained: Option<Retained>,
    /// Where the source of events said that the next read goes on.
    pub(super) events: Option<String>,
    pub(super) history: Option<history::Scan>,
    pub(super) recent: history::Reconciliations,
    pub(super) reach: history::Reach,
    pub(super) recorded: history::Recorded,
    pub(super) failing: history::Failing,
    pub(super) slow: history::SlowBodies,
}
pub(super) struct WorkResult {
    pub event: FleetCollectionEvent,
    pub source: Option<CollectionDescription>,
    pub outcome: Outcome,
    pub cost: culprit_protocol::read_metrics::ReadCost,
    /// What this settled read found before doing its optional work.
    pub measured_loads: ReadLoads,
    /// The full queue that refused this read.
    pub refused: Option<Error>,
    /// The queue takes nothing more before it has settled what an earlier read left behind.
    pub needs_recovery: bool,
    pub changed: Option<Box<ChangedDatabase>>,
    /// The source's own record has to show that this read has ended.
    pub doubt: Option<Doubt>,
}
/// Why the collector doesn't know what became of a read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Doubt {
    /// Its incident couldn't take the receipt.
    NoReceipt,
    /// The provider returned something that belongs to another request or question.
    OtherAnswer,
}
impl WorkResult {
    pub fn load_check(&self) -> LoadCheck {
        let pressure = self.event.diagnostic.as_ref().and_then(|diagnostic| diagnostic.pressure.as_ref());
        let refused_by = pressure
            .map(|pressure| RefusedBy { scope: pressure.scope, resource: pressure.load().map(|load| load.resource) });
        LoadCheck {
            refused_by,
            reading: pressure.cloned(),
            passed: self.measured_loads.passed.clone(),
            high: self.measured_loads.high.clone(),
        }
    }
}
/// When one piece of work passed each of its steps.
pub(super) struct Times {
    pub rested: Option<PoolRest>,
    pub waited: Duration,
    pub analysis: Duration,
    pub selected: Instant,
    pub stages: Stages,
}
impl Times {
    /// A question whose first statement was never sent counts up to its turn.
    pub fn until_dispatch(&self) -> Duration {
        self.stages.get(&ReadStage::Dispatched).map_or(Duration::ZERO, |sent| *sent - self.selected)
    }
    /// What it brought is safe now.
    pub fn until_now(&self) -> WorkTimes {
        let now = Instant::now();
        let at = |stage| self.stages.get(&stage).copied();
        let (admitted, sent, ended) = (at(ReadStage::Admitted), at(ReadStage::Dispatched), at(ReadStage::Ended));
        let between = |from: Option<Instant>, until: Option<Instant>| Some(millis(until? - from?));
        WorkTimes {
            rested: self.rested,
            waited_ms: millis(self.waited),
            analysis_ms: millis(self.analysis),
            prepared_ms: millis(admitted.unwrap_or(now) - self.selected),
            started_ms: between(admitted, sent),
            source_ms: between(sent, ended),
            stored_ms: between(ended, Some(now)),
        }
    }
}
pub(super) fn millis(time: Duration) -> u64 {
    u64::try_from(time.as_millis()).unwrap_or(u64::MAX)
}
/// The connection leads to another database than the one that its checkpoint belongs to.
#[derive(Debug)]
pub(super) struct OtherDatabase {
    expected: DatabaseIdentity,
    found: DatabaseIdentity,
}
pub(super) struct WorkIdentity<'a> {
    target: &'a str,
    connection: &'a str,
    schedule: &'a str,
}
impl<'a> From<&'a Job> for WorkIdentity<'a> {
    fn from(job: &'a Job) -> Self {
        Self { target: &job.target, connection: &job.connection, schedule: &job.schedule.id }
    }
}
impl<'a> From<&'a FocusedJob> for WorkIdentity<'a> {
    fn from(job: &'a FocusedJob) -> Self {
        Self { target: &job.target, connection: &job.connection, schedule: &job.recipe_id }
    }
}
pub(super) async fn execute(
    backend: &AdmittedBackend<'_>,
    journal: &FleetJournal,
    storage: &mut CaptureStorage<'_, NativeRange>,
    job: &Job,
    cancellation: &CancellationToken,
    now: DateTime<Utc>,
) -> Result<WorkResult> {
    let mut checkpoint = journal.load(&job.key).await?;
    if (matches!(job.schedule.collection, ScheduledCollection::QueryHistory { .. }) && checkpoint.pending.is_some())
        || (!matches!(job.schedule.collection, ScheduledCollection::QueryHistory { .. })
            && checkpoint.history.is_some())
    {
        return Err(locate_error!(state_failed()));
    }
    if let ScheduledCollection::QueryHistory { lookback_seconds, reconcile_seconds } = job.schedule.collection {
        return history::step(
            backend,
            journal,
            storage,
            job,
            cancellation,
            &mut checkpoint,
            history::Policy {
                now,
                lookback_seconds: if job.lane == HistoryLane::Current { reconcile_seconds } else { lookback_seconds },
                until_age_seconds: if job.lane == HistoryLane::Backfill { reconcile_seconds } else { 0 },
                reconcile_seconds,
            },
        )
        .await;
    }
    let (request, gap) = match windows::request(&job.schedule, &job.subject, &checkpoint, now) {
        Ok(window) => window,
        // This machine's clock was set back. Nothing was read, so only this schedule waits.
        Err(error) if CollectionStop::from_error(&error) == CollectionStop::ClockMovedBack => {
            let mut result = failure(job, FleetWork::Capture, error, SourceWorkState::NotStarted)?;
            result.outcome = Outcome::Skipped { more: false };
            return Ok(result);
        }
        Err(error) => return Err(error),
    };
    // A restart before progress commits must dispatch exactly this request, including the original gap.
    checkpoint.pending = Some(request.clone());
    checkpoint.pending_gap = gap.clone();
    journal.save(&job.key, &checkpoint).await?;
    let capture = match backend.capture(&job.connection, request, storage.outbox, cancellation).await {
        Ok(capture) => capture,
        Err(error) => {
            let mut failure = capture_failure(job, error, gap, backend)?;
            failure = answered(failure);
            let has_read_nothing = matches!(failure.outcome, Outcome::Pressure | Outcome::NotOffered)
                || failure.event.not_set_up().is_some();
            if has_read_nothing && checkpoint.reopen_window() {
                journal.save(&job.key, &checkpoint).await?;
                failure.event.gap = None;
            }
            return Ok(failure);
        }
    };
    let progress = match checkpoint.after_capture(job, &capture, now) {
        Ok(progress) => progress,
        Err(Refusal::Capture(error)) => return capture_failure(job, error, gap, backend),
        Err(Refusal::OtherDatabase(other)) => {
            return changed(job, FleetWork::Capture, *other, Some(capture.manifest.capture), backend.source_work());
        }
        Err(Refusal::Checkpoint(error)) => return Err(error),
    };
    let on_complete = progress.on_complete();
    journal.save_progress(&job.key, &progress.next, progress.durable_gaps).await?;
    let mut result = completed_for(job.into(), capture, backend.source_work(), progress.event_gap, on_complete)?;
    if let Some(expired) = progress.expired {
        result.outcome = expired;
    }
    Ok(answered(result))
}

/// A server that doesn't have what the read asks for has answered it with that, and so has one on which nobody has set it up
/// yet. So nothing failed and nothing is lost. The window of the read begins anew after another start of the server, or once
/// it is set up.
fn answered(result: WorkResult) -> WorkResult {
    // Without a confirmed end the read may still run, whatever the server said.
    if matches!(result.outcome, Outcome::Failed) {
        return result;
    }
    let (coverage, outcome) = if result.event.is_not_offered() {
        (SourceState::NotApplicable, Outcome::NotOffered)
    } else if result.event.not_set_up().is_some() {
        // Somebody can set it up at any time, so the next try comes as after any other refusal.
        (SourceState::Unavailable, result.outcome)
    } else {
        return result;
    };
    let event = FleetCollectionEvent {
        status: CollectionStatus::Complete,
        native_coverage: Some(coverage),
        error_code: None,
        gap: None,
        ..result.event
    };
    WorkResult { event, outcome, ..result }
}

impl Checkpoint {
    /// A checkpoint belongs to one database for good. It stays as it is when the read came from another one.
    pub(super) fn pin_target(&mut self, target: &CollectionTarget) -> Result<Option<OtherDatabase>> {
        let current = target.telemetry_id()?;
        if let Some(before) = &self.target
            && before.telemetry_id()? != current
        {
            return match (before.database(), target.database()) {
                (Some(expected), Some(found)) => {
                    Ok(Some(OtherDatabase { expected: expected.clone(), found: found.clone() }))
                }
                _ => Err(locate_error!(CollectionStop::SourceChanged.error())),
            };
        }
        self.target = Some(target.clone());
        Ok(None)
    }
}

/// The read has ended, and what it brought is kept under the name of its own database. It moves no checkpoint.
pub(super) fn changed(
    job: &Job,
    work: FleetWork,
    OtherDatabase { expected, found }: OtherDatabase,
    capture: Option<CaptureIdentity>,
    source_work: SourceWorkState,
) -> Result<WorkResult> {
    let error = locate_error!(CollectionStop::SourceChanged.error(), "fleet.target.same_database");
    let mut result = failure(job, work, error, source_work)?;
    result.event.capture = capture;
    let (target, connection) = (job.target.clone(), job.connection.clone());
    result.changed = Some(Box::new(ChangedDatabase { target, connection, expected, found }));
    Ok(result)
}

pub(super) fn completed_for(
    identity: WorkIdentity<'_>,
    capture: CaptureResult,
    source_work: SourceWorkState,
    gap: Option<TelemetryRange>,
    on_complete: Outcome,
) -> Result<WorkResult> {
    let CaptureResult { manifest, diagnostic } = capture;
    if manifest.status == CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed) {
        return Err(locate_error!(CollectionStop::CancellationUnconfirmed.error()));
    }
    let error_code = manifest.files.iter().find(|file| file.status == manifest.status).and_then(|file| file.error_code);
    let outcome = match manifest.status {
        CollectionStatus::Complete => on_complete,
        CollectionStatus::Incomplete(stopped) => Outcome::after_stop(stopped, error_code, Some(source_work)),
    };
    let cost = recorded_cost(&manifest);
    let measured_loads = checked_loads(&manifest, source_work);
    let native_coverage = manifest
        .description
        .as_ref()
        .map(|description| description.observation.native_coverage_state())
        .transpose()?
        .flatten()
        .map(|coverage| {
            if manifest.status != CollectionStatus::Complete
                && matches!(coverage, culprit_model::SourceState::Collected | culprit_model::SourceState::Empty)
            {
                culprit_model::SourceState::Partial
            } else {
                coverage
            }
        });
    // An unfinished capture has its diagnostic, and none of its sources delivered anything.
    let snapshot = manifest
        .description
        .as_ref()
        .filter(|_| manifest.status == CollectionStatus::Complete)
        .and_then(|description| description.observation.snapshot());
    let of_snapshot = |is_named: fn(&&StateSourceCoverage) -> bool| {
        snapshot.map(|snapshot| snapshot.sources.iter().filter(is_named).cloned().collect()).unwrap_or_default()
    };
    let unavailable_sources = of_snapshot(|source| {
        source.state == culprit_model::SourceState::Unavailable
            || source.missing_right.is_some()
            || source.unusable_entries().is_some()
    });
    let is_list = snapshot.is_some_and(|snapshot| snapshot.dataset.is_catalog());
    let cut_lists = if is_list { of_snapshot(|source| source.cut_message().is_some()) } else { vec![] };
    let poll = manifest.description.as_ref().and_then(|read| Some((read, &read.observation.activity()?.coverage)));
    let hidden_start = poll.and_then(|(_, coverage)| coverage.hidden_start.clone());
    let untracked_sessions = poll.filter(|_| hidden_start.is_none()).and_then(|(read, coverage)| {
        let answer = coverage.unplaced.clone();
        read.partition.continuity_gap().map(|missing| UntrackedSessions { missing, answer })
    });
    let diagnostic = diagnostic.filter(|_| manifest.status != CollectionStatus::Complete).map(|value| *value);
    Ok(WorkResult {
        source: manifest.description,
        event: FleetCollectionEvent {
            target: identity.target.into(),
            connection: identity.connection.into(),
            schedule: identity.schedule.into(),
            work: FleetWork::Capture,
            status: manifest.status,
            native_coverage,
            unavailable_sources,
            cut_lists,
            untracked_sessions,
            hidden_start,
            resting_definitions: None,
            capture: Some(manifest.capture),
            error_code,
            diagnostic,
            next_allowed_seconds: None,
            gap,
            refused_followup: None,
            followup_delay_ms: None,
            past_load: false,
            times: Default::default(),
        },
        outcome,
        cost,
        measured_loads,
        refused: None,
        needs_recovery: false,
        changed: None,
        doubt: None,
    })
}
/// A stopped or unsettled reader cannot claim that any resource had room. The one exception
/// for shortages is a completed load check that declined the read before it started.
fn checked_loads(manifest: &CollectionManifest, source_work: SourceWorkState) -> ReadLoads {
    let Some(metrics) = manifest.read_metrics.as_ref() else { return ReadLoads::default() };
    if source_work != SourceWorkState::Quiescent
        || !metrics.is_valid()
        || !metrics.client_is_settled()
        || metrics.has_unconfirmed_work()
    {
        return ReadLoads::default();
    }
    let complete = match manifest.status {
        CollectionStatus::Complete => true,
        CollectionStatus::Incomplete(CollectionStop::Pressure | CollectionStop::PressureUnavailable) => false,
        CollectionStatus::Incomplete(_) => return ReadLoads::default(),
    };
    let mut measured = metrics.measured_loads.clone();
    if !complete {
        measured.passed.clear();
    }
    if !measured.high.is_empty() {
        let age = capture_seconds(manifest);
        measured.high.retain_mut(|high| {
            high.sample_age_seconds =
                high.sample_age_seconds.zip(age).and_then(|(sample, capture)| sample.checked_add(capture));
            high.sample_age_seconds.is_some()
        });
    }
    measured
}

/// A check happened during collection. Count the whole capture against its freshness.
fn capture_seconds(manifest: &CollectionManifest) -> Option<u32> {
    let started = parse_time(&manifest.started_at).ok()?;
    let ended = parse_time(manifest.finished_at.as_ref()?).ok()?;
    let elapsed = (ended - started).to_std().ok()?;
    u32::try_from(elapsed.as_secs()).ok()?.checked_add(u32::from(elapsed.subsec_nanos() != 0))
}

pub(super) fn failure(job: &Job, work: FleetWork, error: Error, source_work: SourceWorkState) -> Result<WorkResult> {
    failure_for(job.into(), work, error, None, Some(source_work))
}
/// What the read used counts, also when its answer can't be used.
pub(super) fn capture_failure(
    job: &Job,
    error: Error,
    gap: Option<TelemetryRange>,
    backend: &AdmittedBackend<'_>,
) -> Result<WorkResult> {
    let failure = failure_for(job.into(), FleetWork::Capture, error, gap, Some(backend.source_work()))?;
    Ok(WorkResult { cost: backend.cost(), ..failure })
}
pub(super) fn failure_for(
    identity: WorkIdentity<'_>,
    work: FleetWork,
    error: Error,
    gap: Option<TelemetryRange>,
    source_work: Option<SourceWorkState>,
) -> Result<WorkResult> {
    // The queue refuses a connection whose earlier read may still run. That concerns its server, and no other one.
    let owed = matches!(error.detail, Some(ErrorDetail::Outbox(OutboxProblem::SourceUnconfirmed)));
    let unconfirmed = owed
        || matches!(source_work, Some(SourceWorkState::Active | SourceWorkState::Unconfirmed))
        || matches!(error.detail, Some(ErrorDetail::CollectionStopped(CollectionStop::CancellationUnconfirmed)))
        || error.code == ErrorCode::Timeout
            && error.detail != Some(ErrorDetail::CollectionStopped(CollectionStop::TimedOut))
            && !matches!(source_work, Some(SourceWorkState::NotStarted | SourceWorkState::Quiescent));
    // The runner holds this server from here on. What went wrong first stays with the event.
    let error = match (unconfirmed, error.diagnostic()) {
        (false, _) => error,
        (true, Some(_)) => CollectionStop::CancellationUnconfirmed.error().with_diagnostic_from(&error),
        (true, None) => locate_error!(CollectionStop::CancellationUnconfirmed.error()),
    };
    if !unconfirmed && Ending::of(&error).is_some() {
        return Err(error);
    }
    let stopped = CollectionStop::from_error(&error);
    let refused = OutboxProblem::refused_for_room(&error);
    let outcome = if refused && source_work == Some(SourceWorkState::NotStarted) {
        Outcome::NoRoom
    } else {
        Outcome::after_stop(stopped, Some(error.code), source_work)
    };
    Ok(WorkResult {
        source: None,
        event: FleetCollectionEvent {
            target: identity.target.into(),
            connection: identity.connection.into(),
            schedule: identity.schedule.into(),
            work,
            status: CollectionStatus::Incomplete(stopped),
            native_coverage: None,
            unavailable_sources: vec![],
            cut_lists: vec![],
            untracked_sessions: None,
            hidden_start: None,
            resting_definitions: None,
            capture: None,
            error_code: Some(error.code),
            diagnostic: error.diagnostic().cloned(),
            next_allowed_seconds: None,
            gap,
            refused_followup: None,
            followup_delay_ms: None,
            past_load: false,
            times: Default::default(),
        },
        outcome,
        cost: Default::default(),
        measured_loads: ReadLoads::default(),
        needs_recovery: error.detail == Some(ErrorDetail::Outbox(OutboxProblem::RecoveryRequired)),
        refused: refused.then_some(error),
        changed: None,
        doubt: None,
    })
}
pub(super) fn parse_time(value: &str) -> Result<DateTime<Utc>> {
    culprit_model::parse_utc_instant(value).map_err(|_| locate_error!(state_failed()))
}

#[cfg(test)]
mod tests {
    mod catalogs;
    mod checkpoints;
    mod events;
    mod expiry;

    use culprit_model::{
        error::{DatabaseFailure, DeclaredRight, SourceRefusal},
        error_detail::CollectionStop,
        identity::{NativeIdentity, SharedResourceIdentity, SharedResourceKind},
        locate_error,
    };
    use culprit_protocol::{CollectionStatus, CollectionTarget, FleetWork, SourceWorkState};

    use super::*;

    /// The same right is missing, once for a read that says itself that somebody has to set it up, and once for any other.
    #[test]
    fn a_read_that_nobody_has_set_up_yet_has_not_failed_and_is_asked_again() {
        let settled = |refusal: SourceRefusal, state| {
            let identity = WorkIdentity { target: "target", connection: "source", schedule: "recipe" };
            answered(failure_for(identity, FleetWork::Capture, refusal.into_error(), None, state).unwrap())
        };
        let words = culprit_model::catalog_key!("collection.read_refused.not_set_up");
        let waits = || SourceRefusal::not_set_up("SEE LOG", words);
        let lacks = SourceRefusal::missing_right(&[DeclaredRight::everywhere("SEE LOG")]);

        let set_up_later = settled(waits(), Some(SourceWorkState::Quiescent));
        assert_eq!(set_up_later.event.status, CollectionStatus::Complete);
        assert_eq!(set_up_later.event.native_coverage, Some(SourceState::Unavailable));
        assert_eq!((set_up_later.event.error_code, set_up_later.event.not_set_up()), (None, Some(&waits())));
        assert!(matches!(set_up_later.outcome, Outcome::ReadUnavailable), "it waits longer each time, and not forever");

        let fault = settled(lacks, Some(SourceWorkState::Quiescent));
        assert_eq!(fault.event.status, CollectionStatus::Incomplete(CollectionStop::SourceUnavailable));
        assert_eq!(fault.event.error_code, Some(ErrorCode::PermissionDenied));
        assert!(matches!(fault.outcome, Outcome::ReadUnavailable));

        // Without a confirmed end the read may still run, whatever the server said.
        let may_still_run = settled(waits(), Some(SourceWorkState::Unconfirmed));
        assert!(matches!(may_still_run.outcome, Outcome::Failed));
        assert_ne!(may_still_run.event.status, CollectionStatus::Complete);
    }

    #[test]
    fn only_settled_access_and_capability_failures_can_release_the_pool_early() {
        let fail = |code, state| {
            failure_for(
                WorkIdentity { target: "target", connection: "source", schedule: "recipe" },
                FleetWork::Capture,
                Error::new(code, String::new()),
                None,
                state,
            )
        };
        for code in [ErrorCode::Unsupported, ErrorCode::PermissionDenied, ErrorCode::AuthFailed, ErrorCode::NotFound] {
            for state in [SourceWorkState::NotStarted, SourceWorkState::Quiescent] {
                let retry = fail(code, Some(state)).unwrap();
                // Without its server nobody knows whether a sign-in works or an object is there.
                let known_before = matches!(code, ErrorCode::Unsupported | ErrorCode::PermissionDenied);
                if known_before && state == SourceWorkState::NotStarted {
                    assert!(matches!(retry.outcome, Outcome::NotStarted));
                } else {
                    assert!(matches!(retry.outcome, Outcome::ReadUnavailable));
                }
                assert_eq!(retry.event.status, CollectionStatus::Incomplete(CollectionStop::SourceUnavailable));
                assert_eq!(retry.event.error_code, Some(code));
            }
            assert!(matches!(fail(code, None).unwrap().outcome, Outcome::Failed));
            for state in [SourceWorkState::Active, SourceWorkState::Unconfirmed] {
                let held = fail(code, Some(state)).unwrap();
                assert_eq!(held.event.status, CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed));
                assert!(matches!(held.outcome, Outcome::Failed));
            }
            for stop in [CollectionStop::Pressure, CollectionStop::PressureUnavailable] {
                let outcome = Outcome::after_stop(stop, Some(code), Some(SourceWorkState::Quiescent));
                assert!(matches!(outcome, Outcome::Pressure));
            }
        }
        let code = Some(culprit_model::error::DatabaseCode::Number(10928));
        let full = Error::database(ErrorCode::ConnectionFailed, DatabaseFailure::Unavailable, code)
            .with_detail(ErrorDetail::CollectionStopped(CollectionStop::Pressure));
        let identity = WorkIdentity { target: "target", connection: "source", schedule: "recipe" };
        let full = failure_for(identity, FleetWork::Capture, full, None, Some(SourceWorkState::Quiescent)).unwrap();
        assert!(matches!(full.outcome, Outcome::Pressure));
        assert_eq!(full.load_check(), LoadCheck::default(), "the server named no load");
        let scope = culprit_model::MeasurementScope::Pool;
        let unknown = culprit_model::error::PressureReading::without_sample(scope, None);
        let workers = Some(culprit_model::LimitedResource::Workers);
        let known = culprit_model::error::PressureReading {
            resource: workers,
            metric: Some("workers".into()),
            value: Some(60.0),
            limit: Some(50.0),
            ..unknown.clone()
        };
        for (pool, resource) in [(unknown, None), (known, workers)] {
            let identity = WorkIdentity { target: "target", connection: "source", schedule: "recipe" };
            let ended = Some(SourceWorkState::Quiescent);
            let measured = failure_for(identity, FleetWork::Capture, pool.clone().refusal(), None, ended).unwrap();
            let expected = LoadCheck {
                refused_by: Some(RefusedBy { scope, resource }),
                reading: Some(pool.clone()),
                ..LoadCheck::default()
            };
            assert_eq!(measured.load_check(), expected);
        }
        assert_eq!(full.event.status, CollectionStatus::Incomplete(CollectionStop::Pressure));
        assert_eq!(full.event.diagnostic.unwrap().native_code(), code);
        let unknown = fail(ErrorCode::QueryFailed, Some(SourceWorkState::Quiescent)).unwrap();
        assert!(matches!(unknown.outcome, Outcome::ReadStopped));
    }

    #[test]
    fn a_timeout_can_retry_only_after_an_explicit_capture_owner_proves_its_settlement() {
        for source_work in [
            None,
            Some(SourceWorkState::Active),
            Some(SourceWorkState::Unconfirmed),
            Some(SourceWorkState::NotStarted),
            Some(SourceWorkState::Quiescent),
        ] {
            let result = failure_for(
                WorkIdentity { target: "target", connection: "source", schedule: "recipe" },
                FleetWork::Capture,
                culprit_model::limits::timeout_error(),
                None,
                source_work,
            );
            let retry = result.unwrap();
            if matches!(source_work, Some(SourceWorkState::NotStarted | SourceWorkState::Quiescent)) {
                assert!(matches!(
                    (source_work, retry.outcome),
                    (Some(SourceWorkState::NotStarted), Outcome::NotStarted)
                        | (Some(SourceWorkState::Quiescent), Outcome::OutOfTime)
                ));
                assert_ne!(retry.event.status, CollectionStatus::Complete);
                assert_eq!(retry.event.error_code, Some(ErrorCode::Timeout));
            } else {
                assert_eq!(retry.event.status, CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed));
            }
        }
    }

    #[test]
    fn an_unconfirmed_stop_is_an_event_that_keeps_what_went_wrong_first() {
        let error = locate_error!(CollectionStop::CancellationUnconfirmed.error(), "capture.test.shutdown_unconfirmed");
        let failure = failure_for(
            WorkIdentity {
                target: "private-connection-canary",
                connection: "private-connection-canary",
                schedule: "private-schedule-canary",
            },
            FleetWork::Capture,
            error,
            None,
            Some(SourceWorkState::Unconfirmed),
        )
        .unwrap();
        assert_eq!(failure.event.status, CollectionStatus::Incomplete(CollectionStop::CancellationUnconfirmed));
        let diagnostic = failure.event.diagnostic.as_ref().unwrap();
        assert_eq!(diagnostic.locator_in_test(), Some("capture.test.shutdown_unconfirmed"));
        let health = crate::collector::health::tests::health();
        health.collection(&failure.event).unwrap();
        let metrics = String::from_utf8(health.reply().unwrap().metrics).unwrap();
        assert!(metrics.contains("culprit_collector_failure_diagnostics_total{operation=\"collection\",locator=\"capture.test.shutdown_unconfirmed\",class=\"\"} 1\n"));
    }

    fn pool(namespace: &str) -> CollectionTarget {
        CollectionTarget::Shared(SharedResourceIdentity {
            engine: culprit_model::EngineId::from_static("mssql"),
            kind: SharedResourceKind::Pool,
            namespace: NativeIdentity::new(namespace),
            native: NativeIdentity::new("pool"),
        })
    }

    #[test]
    fn a_resource_change_or_invalid_identity_cannot_replace_the_pinned_subject() {
        let mut checkpoint = Checkpoint::default();
        let original = pool("instance-a");
        assert!(checkpoint.pin_target(&original).unwrap().is_none());
        assert!(checkpoint.pin_target(&pool("instance-b")).is_err());
        assert!(checkpoint.pin_target(&pool("")).is_err());
        assert_eq!(checkpoint.target.as_ref(), Some(&original));
    }

    #[test]
    fn native_database_identity_survives_a_rename_without_permitting_a_recreated_database() {
        let mut checkpoint = Checkpoint::default();
        let mut database = culprit_model::DatabaseIdentity::server(
            culprit_model::EngineId::from_static("fixture"),
            "app",
            "first.invalid",
            5432,
            None,
        );
        database.incarnation = Some("native-resource".into());
        assert!(checkpoint.pin_target(&database.clone().into()).unwrap().is_none());
        database.database = "renamed".into();
        assert!(checkpoint.pin_target(&database.clone().into()).unwrap().is_none());
        let renamed = database.clone();
        database.incarnation = Some("recreated".into());
        let other = checkpoint.pin_target(&database.clone().into()).unwrap().unwrap();
        assert_eq!((other.expected, other.found), (renamed.clone(), database));
        assert_eq!(checkpoint.target, Some(renamed.into()));
    }
}
