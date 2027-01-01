//! Process health and expected work, independent of a healthy source or destination. Metrics contain no SQL.
mod failing;
mod http;
mod readiness;
mod refused_steps;
mod resources;
pub use resources::{JournalBytes, LocalResources, ServiceStatus};
mod synthesis;
#[cfg(any(test, feature = "test-support"))]
#[doc(hidden)]
pub mod tests;
mod undelivered;
mod unread;
use crate::delivery::recovery::EvidenceProblem;
use crate::runs::Runs;
use crate::service::{ArchiveOutage, DatabaseChange, GroupWait, SourceNotice, WaitReason};
use chrono::{DateTime, Utc};
use culprit_model::error_detail::{CollectionStop, DeliveryProblem};
use culprit_model::locate_error;
use culprit_model::{
    Error, Result,
    error::{DatabaseFailure, ErrorDiagnostic, FailureClass, SourceRefusal, StorageCode},
    parse_utc_instant, without_secrets,
};
use culprit_model::{MeasurementScope, SourceState, StateSourceCoverage, i18n::Message};
use culprit_protocol::{
    CollectionStatus, DeliveryBacklog, DeliveryEntry, DiagnosisRefusal, FleetCollectionEvent, FleetHealthInventory,
    FleetScheduleRetry, FleetWork, MonitoringEnrollmentSummary, MonitoringGap, MonitoringGapReason, OutboxHealthStatus,
    QuarantineCounts, RefusalCause, StaleInput, TelemetryRange, UnreadDatabase, collector_fleet::MissingIdentity,
};
pub use http::HealthServer;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::time::Instant;
use undelivered::Undelivered;
pub use unread::{Standstill, pool_rest_sentences, sentences as unread_sentences};

// The maximum inventory has 32,768 schedules, and each can have fourteen lines with its names in them. A
// database has one more.
const MAX_METRICS_BYTES: usize = 128 * 1024 * 1024;
// Limit the labeled series even when a peer sends many valid-looking locators.
const MAX_FAILURE_DIAGNOSTICS: usize = 2_048;
const MAX_STATUS_AGE: Duration = Duration::from_secs(30);

#[derive(Clone)]
pub struct CollectorHealth {
    state: Arc<Mutex<State>>,
}

#[derive(Clone)]
struct State {
    started: Instant,
    began_ms: i64,
    runs: Runs,
    /// Since then the databases are read.
    initialized: Option<Instant>,
    schedules: BTreeMap<(String, String), Schedule>,
    /// By target and recipe. A recipe isn't a schedule of its own.
    followups: BTreeMap<(String, String), Followup>,
    /// How often a read or other work ended early, by connection and reason. Follow-ups count too.
    stops: BTreeMap<(String, String), u64>,
    /// The time of all reads and other work, by connection and part.
    work_times: BTreeMap<(String, &'static str), u64>,
    delivery_errors: BTreeMap<String, u64>,
    deliveries: u64,
    failure_diagnostics: BTreeMap<FailureLabels, u64>,
    failure_diagnostics_overflow: u64,
    outbox: Option<OutboxHealth>,
    /// The limit that the outbox has reached, in words, and when it last refused somebody because of it.
    outbox_limit: Option<String>,
    room_refused: Option<Instant>,
    /// Since when, and what was last known about it.
    archive_outage: Option<(Instant, ArchiveOutage)>,
    /// How many databases wait for something that only the archive has.
    returning: usize,
    stale_input: Option<StaleInput>,
    failed_work: failing::FailedWork,
    refused_diagnoses: BTreeMap<(String, RefusalCause), u64>,
    refused_steps: refused_steps::RefusedSteps,
    /// The databases whose incidents stand still, by connection.
    standstills: BTreeMap<String, Standstill>,
    unusable_evidence: BTreeMap<(String, EvidenceProblem), u64>,
    undelivered: Option<Undelivered>,
    /// What the warehouse lacks for the rows, in words.
    missing_columns: Option<String>,
    unverified_columns: Option<String>,
    warehouse_sign_in: Option<String>,
    archive_backlog: Option<DeliveryBacklog>,
    /// 0 until this run wrote it.
    archive_root_bytes: u64,
    resources: LocalResources,
    /// By observation, as last reported.
    waits: BTreeMap<String, ReportedWait>,
    /// By target.
    changed: BTreeMap<String, DatabaseChange>,
    /// The groups that were too busy for a read, until one that was refused is complete.
    busy: BTreeMap<String, Busy>,
    /// The same by target, for the load of one database.
    busy_databases: BTreeMap<String, Busy>,
    /// Of any work of the fleet, also a follow-up.
    last_attempt: Option<Instant>,
    /// The end of the wait that the fleet last decided on.
    rests_until: Option<Instant>,
    source_enabled: bool,
    monitoring_gaps: u32,
    /// Nothing of these connections is read until somebody corrects them and restarts the collector.
    unusable: BTreeSet<String>,
    synthesis: Option<synthesis::SynthesisHealth>,
}
struct WaitingGroup {
    /// Since its first lost read.
    held: Duration,
    next_check: Duration,
    /// Only if every reason ends by itself.
    resumes: Option<Duration>,
}
#[derive(Clone)]
struct Busy {
    stopped: CollectionStop,
    since: Instant,
}
#[derive(Clone)]
struct ReportedWait {
    at: Instant,
    wait: GroupWait,
}
#[derive(Clone)]
struct Schedule {
    labels: String,
    connection: String,
    group: String,
    /// Whether new incidents show in what it reads.
    finds_incidents: bool,
    maximum_silence: Duration,
    restored_due: Option<Instant>,
    /// The fleet rests until then, or was held until then.
    rests_until: Option<Instant>,
    last_attempt: Option<Instant>,
    last_complete: Option<Instant>,
    /// A long list is read less often than its schedule says, and then the last complete read names the next one.
    pause_after_complete: Option<Instant>,
    /// When its server last answered it, also if there was nothing to read yet or only a part came.
    last_answer: Option<Instant>,
    last_failed: bool,
    /// Why the last attempt ended early. None once an attempt is complete.
    stopped: Option<CollectionStop>,
    /// Whether its server was still too busy for it when it was complete the last time, so that the next one waits again.
    past_load: bool,
    /// What went wrong in the database then, if somebody could tell.
    failure: Option<DatabaseFailure>,
    /// Why the server doesn't answer this read. It answers other ones.
    refused: Option<SourceRefusal>,
    /// The last read that should have worked and didn't. A wait for capacity or for the source isn't one.
    failed_at: Option<Instant>,
    /// The server doesn't have what this read asks for, or nobody has set it up there yet. So nobody misses an answer.
    nothing_missing: bool,
    native_coverage: Option<SourceState>,
    /// Why the last complete read of a list has only a part of it.
    cut_lists: Vec<Message>,
    untracked_sessions: Option<MissingIdentity>,
    /// What the last complete read has nothing of because of a limit.
    limited_sources: unread::LimitedSources,
    resting_definitions: Option<u32>,
    last_native_observation: Option<Instant>,
    attempts: u64,
    complete: u64,
    incomplete: u64,
    lost_seconds: u64,
    lost_until: Option<DateTime<Utc>>,
}
impl Schedule {
    /// Nothing was tried while it was held, and now its schedules get one attempt after the other.
    fn resume(&mut self, now: Instant) {
        self.rests_until = self.rests_until.max(Some(now));
        self.failed_at = None;
    }
    fn record(&mut self, event: &FleetCollectionEvent, now: Instant) {
        self.last_attempt = Some(now);
        self.nothing_missing = event.is_not_offered() || event.not_set_up().is_some();
        self.attempts = self.attempts.saturating_add(1);
        self.rests_until = self.rests_until.max(rest_after(event, now));
        self.resting_definitions = event.resting_definitions.or(self.resting_definitions);
        if was_answered(event) {
            self.last_answer = Some(now);
        }
        self.failure = unread::failure(event.diagnostic.as_ref().and_then(|diagnostic| diagnostic.class));
        if event.work == FleetWork::Capture {
            self.native_coverage = event.native_coverage;
            // A poll that didn't finish doesn't show that sessions can be followed again.
            if event.status == CollectionStatus::Complete {
                self.untracked_sessions = event.untracked_sessions.as_ref().map(|untracked| untracked.missing);
                self.cut_lists = event.cut_lists.iter().filter_map(StateSourceCoverage::cut_message).collect();
                self.limited_sources.record(event, now);
                // Not every source says how much it covers. One that was unavailable has shown nothing.
                if event.native_coverage != Some(SourceState::Unavailable) {
                    self.last_native_observation = Some(now);
                }
            }
        }
        match &event.status {
            CollectionStatus::Complete => {
                self.complete = self.complete.saturating_add(1);
                self.last_complete = Some(now);
                self.pause_after_complete = rest_after(event, now);
                self.last_failed = false;
                self.stopped = None;
                self.past_load = event.past_load;
                // What somebody still has to set up stays named.
                self.refused = event.not_set_up().cloned();
            }
            CollectionStatus::Incomplete(stopped) => {
                self.incomplete = self.incomplete.saturating_add(1);
                self.stopped = Some(*stopped);
                // A timeout in between doesn't show that the server would answer now.
                if let Some(refusal) = event.diagnostic.as_ref().and_then(|diagnostic| diagnostic.refusal.as_ref()) {
                    self.refused = Some(refusal.clone());
                }
                // An expired window is a loss, not a failure. The schedule has moved past it.
                let expired = *stopped == CollectionStop::RetentionGap && event.gap.is_some();
                if !stopped.is_only_early() && !expired {
                    self.last_failed = true;
                    if !matches!(stopped, CollectionStop::Pressure | CollectionStop::Cancelled) {
                        self.failed_at = Some(now);
                    }
                }
            }
        }
        if let Some(gap) = &event.gap {
            self.lose(gap);
        }
    }
    /// The attempts of one window repeat its gap, so only what lies past the last one is new.
    fn lose(&mut self, gap: &TelemetryRange) {
        let TelemetryRange::TimeWindow { from, until } = gap else { return };
        let (Ok(from), Ok(until)) = (parse_utc_instant(from), parse_utc_instant(until)) else { return };
        let from = self.lost_until.map_or(from, |counted| from.max(counted));
        if from < until {
            self.lost_seconds = self.lost_seconds.saturating_add((until - from).num_seconds().unsigned_abs());
            self.lost_until = Some(until);
        }
    }
    fn overdue(&self, now: Instant, started: Instant) -> bool {
        let since = self.last_complete.max(self.pause_after_complete).unwrap_or(started);
        !self.nothing_missing && now.saturating_duration_since(since) > self.maximum_silence
    }
    /// Whether an attempt should have come by now. Work that waits for room in the outbox isn't late.
    fn late(&self, now: Instant, started: Instant, room_refused: Option<Instant>) -> bool {
        let known = [self.last_attempt, self.restored_due, self.rests_until, room_refused];
        let since = known.into_iter().flatten().max().unwrap_or(started);
        now.saturating_duration_since(since) > self.maximum_silence
    }
}
/// What the archive already has isn't read again, so it says nothing about the database.
fn was_answered(event: &FleetCollectionEvent) -> bool {
    match (event.native_coverage, &event.status) {
        (Some(SourceState::Unavailable), _) => false,
        (Some(SourceState::Collected | SourceState::Empty | SourceState::Partial), _) => true,
        (Some(SourceState::NotApplicable) | None, CollectionStatus::Complete) => event.work != FleetWork::SkipCommitted,
        (Some(SourceState::NotApplicable) | None, CollectionStatus::Incomplete(stop)) => {
            *stop == CollectionStop::SourceNotReady
        }
    }
}
/// The end of the rest that a read announced, which can be much longer than the interval of its schedule.
fn rest_after(event: &FleetCollectionEvent, now: Instant) -> Option<Instant> {
    now.checked_add(Duration::from_secs(event.next_allowed_seconds?.into()))
}
#[derive(Clone)]
struct Followup {
    labels: String,
    /// Of the latest one that followed a poll.
    delay_ms: Option<u64>,
    refused: u64,
}
#[derive(Clone)]
struct OutboxHealth {
    sample: culprit_protocol::OutboxHealthSample,
    updated_at: Instant,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
struct FailureLabels {
    operation: &'static str,
    locator: String,
    class: &'static str,
    storage_code: Option<StorageCode>,
}

pub struct HealthReply {
    pub ready: bool,
    pub metrics: Vec<u8>,
}

impl CollectorHealth {
    pub fn new(inventory: &dyn FleetHealthInventory, shard: &str) -> Result<Self> {
        Self::from_inventory(inventory, shard, true)
    }

    /// Startup assignments may have no qualified standard jobs. That remains visible, never healthy coverage.
    pub fn for_assignments(inventory: &dyn FleetHealthInventory, shard: &str) -> Result<Self> {
        Self::from_inventory(inventory, shard, false)
    }

    fn from_inventory(inventory: &dyn FleetHealthInventory, shard: &str, require_schedules: bool) -> Result<Self> {
        let mut schedules = BTreeMap::new();
        inventory.visit_health_schedules(shard, require_schedules, &mut |schedule| {
            let key = (schedule.target.to_owned(), schedule.schedule.to_owned());
            let labels = labels(schedule.connection, &key);
            schedules.insert(
                key,
                Schedule {
                    labels,
                    connection: schedule.connection.to_owned(),
                    group: schedule.admission_group.to_owned(),
                    finds_incidents: schedule.finds_incidents,
                    maximum_silence: schedule.longest_silence,
                    restored_due: None,
                    rests_until: None,
                    last_attempt: None,
                    last_complete: None,
                    pause_after_complete: None,
                    last_answer: None,
                    last_failed: false,
                    stopped: None,
                    past_load: false,
                    failure: None,
                    refused: None,
                    failed_at: None,
                    nothing_missing: false,
                    native_coverage: None,
                    cut_lists: vec![],
                    untracked_sessions: None,
                    limited_sources: Default::default(),
                    resting_definitions: None,
                    last_native_observation: None,
                    attempts: 0,
                    complete: 0,
                    incomplete: 0,
                    lost_seconds: 0,
                    lost_until: None,
                },
            );
            Ok(())
        })?;
        Ok(Self {
            state: Arc::new(Mutex::new(State {
                started: Instant::now(),
                began_ms: crate::clock::now().timestamp_millis(),
                runs: Runs::default(),
                initialized: None,
                schedules,
                followups: BTreeMap::new(),
                stops: BTreeMap::new(),
                work_times: BTreeMap::new(),
                delivery_errors: BTreeMap::new(),
                deliveries: 0,
                failure_diagnostics: BTreeMap::new(),
                failure_diagnostics_overflow: 0,
                outbox: None,
                outbox_limit: None,
                room_refused: None,
                archive_outage: None,
                returning: 0,
                stale_input: None,
                failed_work: Default::default(),
                refused_diagnoses: BTreeMap::new(),
                refused_steps: Default::default(),
                standstills: BTreeMap::new(),
                unusable_evidence: BTreeMap::new(),
                undelivered: None,
                missing_columns: None,
                unverified_columns: None,
                warehouse_sign_in: None,
                archive_backlog: None,
                archive_root_bytes: 0,
                resources: LocalResources::default(),
                waits: BTreeMap::new(),
                changed: BTreeMap::new(),
                busy: BTreeMap::new(),
                busy_databases: BTreeMap::new(),
                last_attempt: None,
                rests_until: None,
                source_enabled: true,
                monitoring_gaps: 0,
                unusable: BTreeSet::new(),
                synthesis: None,
            })),
        })
    }
    pub fn enrollment(
        &self,
        inventory: Option<&dyn FleetHealthInventory>,
        shard: &str,
        summary: &MonitoringEnrollmentSummary,
    ) -> Result<()> {
        let selected = inventory.map(|inventory| Self::new(inventory, shard)).transpose()?;
        let schedules = match selected {
            Some(selected) => {
                let state = selected.state.lock().map_err(|_| locate_error!(DeliveryProblem::Storage.error()))?;
                state.schedules.clone()
            }
            None => BTreeMap::new(),
        };
        let mut state = self.state.lock().map_err(|_| locate_error!(DeliveryProblem::Storage.error()))?;
        if state.initialized.is_some() {
            return Err(locate_error!(DeliveryProblem::InvalidContract.error()));
        }
        state.schedules = schedules;
        state.monitoring_gaps = summary.gaps.len() as u32 + summary.omitted_gaps;
        Ok(())
    }
    pub fn initialized(&self) -> Result<()> {
        self.with(|state| state.initialized = Some(Instant::now()))
    }
    pub fn group_wait(&self, wait: &GroupWait) -> Result<()> {
        let id = match &wait.reason {
            WaitReason::MayStillRun { observation_id, .. } => observation_id,
            WaitReason::IncompleteReads => &wait.group,
        };
        self.with(|state| match wait.next {
            Some(_) => {
                let reported = ReportedWait { at: Instant::now(), wait: wait.clone() };
                state.waits.insert(id.clone(), reported);
            }
            None => {
                state.waits.remove(id);
                let now = Instant::now();
                for schedule in state.schedules.values_mut().filter(|schedule| schedule.group == wait.group) {
                    schedule.resume(now);
                }
            }
        })
    }
    pub fn source_notice(&self, notice: &SourceNotice) -> Result<()> {
        match notice {
            SourceNotice::Wait(wait) => self.group_wait(wait),
            SourceNotice::Changed(change) => self.with(|state| {
                state.changed.insert(change.database.target.clone(), change.clone());
            }),
            SourceNotice::Accepted(change) => self.with(|state| {
                let target = &change.database.target;
                state.changed.remove(target);
                let now = Instant::now();
                for (_, schedule) in state.schedules.iter_mut().filter(|((id, _), _)| id == target) {
                    schedule.resume(now);
                }
            }),
            SourceNotice::Unusable { connection, .. } => self.with(|state| {
                state.unusable.insert(connection.clone());
            }),
            SourceNotice::Usable { connection } => self.with(|state| {
                state.unusable.remove(connection);
            }),
            // Only the log names a record.
            SourceNotice::Unreadable(_) => Ok(()),
        }
    }
    pub fn source_disabled(&self) -> Result<()> {
        self.with(|state| state.source_enabled = false)
    }
    /// Honor the original retry without resetting freshness or counting a new attempt.
    pub fn restored_retry(&self, retry: FleetScheduleRetry<'_>) -> Result<()> {
        let due = Instant::now()
            .checked_add(retry.remaining)
            .ok_or_else(|| locate_error!(DeliveryProblem::InvalidContract.error()))?;
        self.with(|state| {
            let Some(schedule) = state.schedule(retry.target, retry.schedule, retry.connection) else {
                return;
            };
            if schedule.attempts == 0 && !retry.remaining.is_zero() {
                schedule.restored_due = Some(schedule.restored_due.map_or(due, |saved| saved.min(due)));
            }
        })
    }
    /// The databases that nobody has read for a while, or only in part, for whoever asks beside the collector.
    pub fn unread(&self) -> Result<Vec<UnreadDatabase>> {
        let state = self.state.lock().map_err(|_| locate_error!(DeliveryProblem::Storage.error()))?;
        Ok(state.unread(Instant::now()))
    }
    pub fn resting(&self, rest: Duration) -> Result<()> {
        self.with(|state| state.rests_until = Instant::now().checked_add(rest))
    }
    /// Returns the gap when a server refuses this read for the first time, or for another reason than before.
    pub fn collection(&self, event: &FleetCollectionEvent) -> Result<Option<MonitoringGap>> {
        let is_followup = event.followup_delay_ms.is_some() || event.refused_followup.is_some();
        let stopped = match event.status {
            CollectionStatus::Incomplete(stopped) => Some((event.connection.clone(), word(stopped)?)),
            CollectionStatus::Complete => None,
        };
        let mut gap = None;
        self.with(|state| {
            let is_known = state
                .schedules
                .iter()
                .any(|((target, _), known)| *target == event.target && known.connection == event.connection);
            if is_known && is_followup {
                let key = (event.target.clone(), event.schedule.clone());
                let labels = labels(&event.connection, &key);
                let known = state.followups.entry(key).or_insert(Followup { labels, delay_ms: None, refused: 0 });
                known.delay_ms = event.followup_delay_ms.or(known.delay_ms);
                known.refused = known.refused.saturating_add(u64::from(event.refused_followup.is_some()));
            }
            if let Some(stopped) = stopped.filter(|_| is_known) {
                let count = state.stops.entry(stopped).or_default();
                *count = count.saturating_add(1);
            }
            for (part, milliseconds) in event.times.parts().filter(|_| is_known) {
                let total = state.work_times.entry((event.connection.clone(), part)).or_default();
                *total = total.saturating_add(milliseconds);
            }
            let now = Instant::now();
            state.last_attempt = Some(now);
            let pressure = match event.status {
                CollectionStatus::Incomplete(
                    stopped @ (CollectionStop::Pressure | CollectionStop::PressureUnavailable),
                ) => Some(stopped),
                _ => None,
            };
            // What the archive already has says nothing about the source.
            let has_room = event.status == CollectionStatus::Complete && event.work != FleetWork::SkipCommitted;
            // An activity poll goes on while its server is busy, and so does a read that was put off for too long. Their
            // answers don't show that this is over.
            let is_over = has_room && !event.past_load && state.waited_for_room(event);
            if (pressure.is_some() || is_over)
                && let Some(group) = state.group(&event.target, &event.connection)
            {
                let measured = event.diagnostic.as_ref().and_then(|diagnostic| diagnostic.pressure.as_ref());
                let is_own = measured.is_some_and(|load| load.scope == MeasurementScope::Database);
                if let Some(stopped) = pressure {
                    state.rest(rest_after(event, now), |target, schedule| match is_own {
                        true => target == event.target,
                        false => schedule.group == group,
                    });
                    let (busy, key) = match is_own {
                        true => (&mut state.busy_databases, event.target.clone()),
                        false => (&mut state.busy, group),
                    };
                    busy.entry(key).or_insert(Busy { stopped, since: now }).stopped = stopped;
                } else {
                    state.busy.remove(&group);
                    state.busy_databases.remove(&event.target);
                }
            }
            let Some(schedule) = state.schedule(&event.target, &event.schedule, &event.connection) else {
                return;
            };
            let known = schedule.refused.clone();
            schedule.record(event, now);
            gap = schedule.refused.as_ref().filter(|refusal| known.as_ref() != Some(refusal)).map(|refusal| {
                MonitoringGap {
                    target: event.target.clone(),
                    recipe_id: Some(event.schedule.clone()),
                    reason: MonitoringGapReason::Refused,
                    cause: Some(refusal.message().render()),
                }
            });
            if matches!(event.status, CollectionStatus::Incomplete(_)) {
                state.record_failure("collection", event.diagnostic.as_ref());
            }
        })?;
        Ok(gap)
    }
    pub fn delivery(&self, result: &Result<DeliveryEntry>) -> Result<()> {
        self.with(|state| match result {
            Ok(_) => state.deliveries = state.deliveries.saturating_add(1),
            Err(error) => {
                let name = match error.detail {
                    Some(culprit_model::ErrorDetail::Delivery(problem)) => serde_json::to_value(problem)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_else(|| "unknown".into()),
                    _ => "unknown".into(),
                };
                let count = state.delivery_errors.entry(name).or_default();
                *count = count.saturating_add(1);
                state.record_failure("delivery", error.diagnostic());
            }
        })
    }
    pub fn outbox(&self, status: &dyn OutboxHealthStatus) -> Result<()> {
        let sample = status.health_sample();
        self.with(|state| state.outbox = Some(OutboxHealth { sample, updated_at: Instant::now() }))
    }
    /// The limit that refused the last write, until something frees room.
    pub fn outbox_refusal(&self, refusal: Option<&Error>) -> Result<()> {
        self.with(|state| {
            state.outbox_limit = refusal.map(|error| error.message.clone());
            if refusal.is_some() {
                state.room_refused = Some(Instant::now());
            }
        })
    }
    pub fn archive(&self, outage: Option<&ArchiveOutage>) -> Result<()> {
        self.with(|state| {
            let since = |outage: &ArchiveOutage| Instant::now().checked_sub(outage.lasted);
            state.archive_outage = outage.and_then(|outage| Some((since(outage)?, outage.clone())));
        })
    }
    /// How many databases wait for their last diagnosis, or for samples older than their new ones.
    pub fn returning(&self, databases: usize) -> Result<()> {
        self.with(|state| state.returning = databases)
    }
    pub fn stale_input(&self, input: Option<StaleInput>) -> Result<()> {
        self.with(|state| state.stale_input = input)
    }
    /// When this process began, on the clock of its machine.
    pub fn began_ms(&self) -> Result<i64> {
        self.state.lock().map(|state| state.began_ms).map_err(|_| locate_error!(DeliveryProblem::Storage.error()))
    }
    /// The last starts of the collector and the end of its last run.
    pub fn runs(&self, runs: Runs) -> Result<()> {
        self.with(|state| state.runs = runs)
    }
    /// What the outbox and both delivery journals know about work that failed.
    pub fn failing(&self, lists: [crate::failing::Failing; 3], now_ms: i64) -> Result<()> {
        let failed = failing::FailedWork::new(&lists, now_ms);
        self.with(|state| state.failed_work = failed)
    }
    /// How many samples of this connection ended without findings, and why.
    pub fn refused_diagnosis(&self, connection: &str, refusal: &DiagnosisRefusal, samples: u64) -> Result<()> {
        self.with(|state| {
            let before = state.refused_diagnoses.insert((connection.to_owned(), refusal.cause()), samples);
            if before != Some(samples) {
                state.refused_steps.note(connection, refusal, Instant::now());
            }
        })
    }
    /// All connections of which no poll could be used for a while.
    pub fn standstills(&self, standstills: BTreeMap<String, Standstill>) -> Result<()> {
        self.with(|state| state.standstills = standstills)
    }
    /// One more sample of this connection can't be used, and why.
    pub fn unusable_evidence(&self, connection: &str, problem: EvidenceProblem) -> Result<()> {
        self.with(|state| *state.unusable_evidence.entry((connection.to_owned(), problem)).or_default() += 1)
    }
    /// The size of the one object that the archive writes again with every commit.
    pub fn archive_root(&self, bytes: u64) -> Result<()> {
        self.with(|state| state.archive_root_bytes = bytes)
    }
    /// What this warehouse still has to get: what delivery holds on this machine, and how many ranges the archive says.
    pub fn backlog(&self, store: &'static str, backlog: DeliveryBacklog, undelivered: u64) -> Result<()> {
        self.with(|state| state.undelivered = Some(Undelivered { store, count: undelivered, backlog }))
    }
    pub fn missing_columns(&self, text: Option<String>) -> Result<()> {
        self.with(|state| state.missing_columns = text)
    }
    pub fn unverified_columns(&self, text: Option<String>) -> Result<()> {
        self.with(|state| state.unverified_columns = text)
    }
    pub fn warehouse_sign_in(&self, store: &str, reason: Option<String>) -> Result<()> {
        let text =
            reason.map(|reason| culprit_model::t!("collector.ready.warehouse_sign_in", store = store, reason = reason));
        self.with(|state| state.warehouse_sign_in = text)
    }
    pub fn archive_backlog(&self, backlog: DeliveryBacklog) -> Result<()> {
        self.with(|state| state.archive_backlog = Some(backlog))
    }
    pub fn reply(&self) -> Result<HealthReply> {
        use std::io::Write;
        let state = self.state.lock().map_err(|_| locate_error!(DeliveryProblem::Storage.error()))?.clone();
        let now = Instant::now();
        let mut body = crate::durable_fs::LimitedBuffer::new(MAX_METRICS_BYTES);
        let reasons = state.reasons(now);
        writeln!(body, "culprit_collector_uptime_seconds {}", now.duration_since(state.started).as_secs())
            .map_err(|_| locate_error!(metric_error()))?;
        let refused = state.schedules.values().filter(|schedule| schedule.refused.is_some()).count() as u32;
        writeln!(body, "culprit_collector_monitoring_gaps {}", state.monitoring_gaps + refused)
            .map_err(|_| locate_error!(metric_error()))?;
        writeln!(body, "culprit_collector_unusable_connections {}", state.unusable.len())
            .map_err(|_| locate_error!(metric_error()))?;
        if let Some(synthesis) = &state.synthesis {
            synthesis.write_metrics(&mut body)?;
        }
        for ((target, _), schedule) in &state.schedules {
            let overdue = state.source_enabled && schedule.overdue(now, state.started);
            let failed = state.source_enabled && schedule.last_failed;
            for (name, count) in [
                ("attempts_total", schedule.attempts),
                ("completed_operations_total", schedule.complete),
                ("incomplete_operations_total", schedule.incomplete),
                ("lost_history_seconds_total", schedule.lost_seconds),
                ("failed", u64::from(failed)),
                ("overdue", u64::from(overdue)),
            ] {
                writeln!(body, "culprit_collector_schedule_{name}{{{}}} {count}", schedule.labels)
                    .map_err(|_| locate_error!(metric_error()))?;
            }
            // An absent timestamp remains unknown, rather than an invented successful age of zero.
            if let Some(count) = schedule.resting_definitions {
                writeln!(body, "culprit_collector_schedule_resting_definitions{{{}}} {count}", schedule.labels)
                    .map_err(|_| locate_error!(metric_error()))?;
            }
            for (name, at) in [
                ("last_attempt_age_seconds", schedule.last_attempt),
                ("last_completed_operation_age_seconds", schedule.last_complete),
                ("last_native_observation_age_seconds", schedule.last_native_observation),
            ] {
                if let Some(at) = at {
                    writeln!(
                        body,
                        "culprit_collector_schedule_{name}{{{}}} {}",
                        schedule.labels,
                        now.duration_since(at).as_secs()
                    )
                    .map_err(|_| locate_error!(metric_error()))?;
                }
            }
            if let Some(coverage) = schedule.native_coverage {
                let state = match coverage {
                    SourceState::Collected => "collected",
                    SourceState::Empty => "empty",
                    SourceState::Partial => "partial",
                    SourceState::Unavailable => "unavailable",
                    SourceState::NotApplicable => "not-applicable",
                };
                writeln!(body, "culprit_collector_schedule_native_coverage{{{},state=\"{state}\"}} 1", schedule.labels)
                    .map_err(|_| locate_error!(metric_error()))?;
            }
            // A read that is held back has not been missed.
            let waits = state.held_back(target, schedule);
            for stopped in schedule.stopped.into_iter().chain(waits.filter(|_| schedule.stopped != waits)) {
                let reason = word(stopped)?;
                writeln!(body, "culprit_collector_schedule_stopped{{{},reason=\"{reason}\"}} 1", schedule.labels)
                    .map_err(|_| locate_error!(metric_error()))?;
            }
            if let Some(refusal) = &schedule.refused {
                let (reason, needs) = refusal.labels();
                let (names, needs) = (&schedule.labels, label(&needs));
                writeln!(body, "culprit_collector_schedule_refused{{{names},reason=\"{reason}\",needs=\"{needs}\"}} 1")
                    .map_err(|_| locate_error!(metric_error()))?;
            }
            if let Some(part) = schedule.untracked_sessions {
                let part = word(part)?;
                writeln!(
                    body,
                    "culprit_collector_schedule_untracked_sessions{{{},missing=\"{part}\"}} 1",
                    schedule.labels
                )
                .map_err(|_| locate_error!(metric_error()))?;
            }
        }
        for Followup { labels, delay_ms, refused } in state.followups.values() {
            for (name, value) in [("delay_milliseconds", *delay_ms), ("refused_total", Some(*refused))] {
                let Some(value) = value else { continue };
                writeln!(body, "culprit_collector_followup_{name}{{{labels}}} {value}")
                    .map_err(|_| locate_error!(metric_error()))?;
            }
        }
        for ((connection, reason), count) in &state.stops {
            let connection = label(connection);
            writeln!(
                body,
                "culprit_collector_stopped_operations_total{{connection=\"{connection}\",reason=\"{reason}\"}} {count}"
            )
            .map_err(|_| locate_error!(metric_error()))?;
        }
        for ((connection, part), milliseconds) in &state.work_times {
            let connection = label(connection);
            writeln!(
                body,
                "culprit_collector_work_milliseconds_total{{connection=\"{connection}\",part=\"{part}\"}} {milliseconds}"
            )
            .map_err(|_| locate_error!(metric_error()))?;
        }
        for (problem, count) in &state.delivery_errors {
            writeln!(body, "culprit_collector_delivery_errors_total{{problem=\"{problem}\"}} {count}")
                .map_err(|_| locate_error!(metric_error()))?;
        }
        for (labels, count) in &state.failure_diagnostics {
            let FailureLabels { operation, locator, class, storage_code } = labels;
            write!(
                body,
                "culprit_collector_failure_diagnostics_total{{operation=\"{operation}\",locator=\"{locator}\",class=\"{class}\""
            )
            .map_err(|_| locate_error!(metric_error()))?;
            if let Some(code) = storage_code {
                write!(body, ",system_code=\"{code}\"").map_err(|_| locate_error!(metric_error()))?;
            }
            writeln!(body, "}} {count}").map_err(|_| locate_error!(metric_error()))?;
        }
        if state.failure_diagnostics_overflow > 0 {
            writeln!(
                body,
                "culprit_collector_failure_diagnostics_overflow_total {}",
                state.failure_diagnostics_overflow
            )
            .map_err(|_| locate_error!(metric_error()))?;
        }
        writeln!(body, "culprit_collector_delivery_steps_total {}", state.deliveries)
            .map_err(|_| locate_error!(metric_error()))?;
        writeln!(body, "culprit_collector_source_fenced {}", u8::from(!state.waits.is_empty()))
            .map_err(|_| locate_error!(metric_error()))?;
        for (group, WaitingGroup { held, next_check, resumes }) in state.waiting_groups(now) {
            let group = label(&group);
            let ends = if resumes.is_some() { "by-itself" } else { "when-confirmed" };
            let held = Some((format!("held_seconds{{group=\"{group}\",ends=\"{ends}\"}}"), held));
            let others = [("next_check", Some(next_check)), ("resumes", resumes)];
            let others = others.map(|(name, at)| Some((format!("{name}_seconds{{group=\"{group}\"}}"), at?)));
            for (name, wait) in held.into_iter().chain(others.into_iter().flatten()) {
                writeln!(body, "culprit_collector_source_{name} {}", wait.as_secs())
                    .map_err(|_| locate_error!(metric_error()))?;
            }
        }
        writeln!(body, "culprit_collector_source_enabled {}", u8::from(state.source_enabled))
            .map_err(|_| locate_error!(metric_error()))?;
        if let Some(Undelivered { count, backlog, .. }) = &state.undelivered {
            writeln!(body, "culprit_collector_undelivered_ranges {count}")
                .map_err(|_| locate_error!(metric_error()))?;
            write_oldest(&mut body, "delivery", "unsent", backlog.oldest_unsent_collection_ms)?;
        }
        let undelivered = state.undelivered.as_ref().map(|undelivered| &undelivered.backlog);
        for (owner, backlog) in [("archive", state.archive_backlog.as_ref()), ("delivery", undelivered)] {
            let Some(backlog) = backlog else { continue };
            writeln!(body, "culprit_collector_{owner}_pending_ranges {}", backlog.pending)
                .map_err(|_| locate_error!(metric_error()))?;
            writeln!(body, "culprit_collector_{owner}_quarantined_ranges {}", backlog.quarantined)
                .map_err(|_| locate_error!(metric_error()))?;
            write_quarantines(&mut body, owner, &backlog.quarantine_rules)?;
            write_oldest(&mut body, owner, "pending", backlog.oldest_pending_collection_ms)?;
        }
        let silent = state.archive_outage.as_ref().map_or(0, |(since, _)| now.duration_since(*since).as_secs().max(1));
        writeln!(body, "culprit_collector_archive_silent_seconds {silent}")
            .map_err(|_| locate_error!(metric_error()))?;
        writeln!(body, "culprit_collector_archive_root_bytes {}", state.archive_root_bytes)
            .map_err(|_| locate_error!(metric_error()))?;
        unread::write_metrics(&mut body, &state.unread(now), crate::clock::now().timestamp_millis())
            .map_err(|_| locate_error!(metric_error()))?;
        state.resources.write_metrics(&mut body).map_err(|_| locate_error!(metric_error()))?;
        state.failed_work.write_metrics(&mut body)?;
        let starts = state.runs.starts_within_an_hour(crate::clock::now().timestamp_millis());
        writeln!(body, "culprit_collector_starts_within_an_hour {starts}")
            .map_err(|_| locate_error!(metric_error()))?;
        if let Some(end) = state.runs.last_end() {
            writeln!(body, "culprit_collector_last_end{{reason=\"{}\"}} 1", end.reason.word())
                .map_err(|_| locate_error!(metric_error()))?;
        }
        if let Some(input) = &state.stale_input {
            let moved = input.moved.as_ref().map_or_else(|| "unknown".to_owned(), ToString::to_string);
            writeln!(body, "culprit_collector_diagnosis_stale{{moved=\"{moved}\"}} 1")
                .map_err(|_| locate_error!(metric_error()))?;
            write_oldest(&mut body, "diagnosis", "pending", input.collected_until_ms)?;
        }
        // One question can break several rules. The metric doesn't name them, so they are one series.
        let mut refused = BTreeMap::<_, u64>::new();
        for ((connection, cause), samples) in &state.refused_diagnoses {
            *refused.entry((connection, cause.reason())).or_default() += samples;
        }
        for ((connection, reason), samples) in refused {
            let connection = label(connection);
            writeln!(
                body,
                "culprit_collector_diagnosis_refused_total{{connection=\"{connection}\",reason=\"{reason}\"}} {samples}",
            )
            .map_err(|_| locate_error!(metric_error()))?;
        }
        for ((connection, problem), samples) in &state.unusable_evidence {
            let connection = label(connection);
            writeln!(
                body,
                "culprit_collector_evidence_unusable_total{{connection=\"{connection}\",reason=\"{}\"}} {samples}",
                problem.reason()
            )
            .map_err(|_| locate_error!(metric_error()))?;
        }
        if let Some(OutboxHealth { sample: outbox, updated_at }) = &state.outbox {
            // A queue that can't be read has no line here. A count of zero always means an empty queue.
            if now.duration_since(*updated_at) <= MAX_STATUS_AGE {
                writeln!(body, "culprit_collector_outbox_pending_captures {}", outbox.unarchived)
                    .map_err(|_| locate_error!(metric_error()))?;
                write_oldest(&mut body, "outbox", "pending", outbox.oldest_unarchived_ms)?;
            }
            write_quarantines(&mut body, "outbox", &outbox.quarantine_rules)?;
            for (name, count) in [
                ("charged_bytes", outbox.charged_bytes),
                ("limit_bytes", outbox.limits.max_bytes),
                ("captures", u64::from(outbox.captures)),
                ("limit_captures", u64::from(outbox.limits.max_captures)),
                ("connection_controls_pending", u64::from(outbox.connection_controls_pending)),
                ("source_debts", u64::from(outbox.source_debts)),
                ("unconfirmed_sources", u64::from(outbox.unconfirmed_sources)),
                ("unfinished", u64::from(outbox.unfinished)),
            ] {
                writeln!(body, "culprit_collector_outbox_{name} {count}").map_err(|_| locate_error!(metric_error()))?;
            }
            for (connection, kinds) in &outbox.dropped_context {
                let connection = label(connection);
                writeln!(body, "culprit_collector_outbox_dropped_context{{connection=\"{connection}\"}} {kinds}")
                    .map_err(|_| locate_error!(metric_error()))?;
            }
        }
        readiness::write_metrics(&mut body, &reasons)?;
        Ok(HealthReply { ready: readiness::is_ready(&reasons), metrics: body.into_bytes() })
    }
    fn with(&self, update: impl FnOnce(&mut State)) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| locate_error!(DeliveryProblem::Storage.error()))?;
        update(&mut state);
        Ok(())
    }
}
impl State {
    fn waits(&self, now: Instant) -> Vec<GroupWait> {
        let waiting = self.waits.values().map(|ReportedWait { at, wait }| {
            let since_report = now.saturating_duration_since(*at);
            GroupWait {
                waited: wait.waited + since_report,
                resumes: wait.resumes.map(|resumes| resumes.saturating_sub(since_report)),
                next: wait.next.map(|next| next.saturating_sub(since_report)),
                ..wait.clone()
            }
        });
        waiting.collect()
    }
    fn group(&self, target: &str, connection: &str) -> Option<String> {
        let of_target = |((name, _), schedule): (&(String, String), &Schedule)| {
            (name == target && schedule.connection == connection).then(|| schedule.group.clone())
        };
        self.schedules.iter().find_map(of_target)
    }
    /// Until then nobody expects an attempt of these schedules.
    fn rest(&mut self, until: Option<Instant>, is_resting: impl Fn(&str, &Schedule) -> bool) {
        for ((target, _), schedule) in &mut self.schedules {
            if is_resting(target, schedule) {
                schedule.rests_until = schedule.rests_until.max(until);
            }
        }
    }
    /// Whether its server was too busy for the last attempt of the same schedule, also if that one went out anyway.
    fn waited_for_room(&self, event: &FleetCollectionEvent) -> bool {
        let schedule = self.schedules.get(&(event.target.clone(), event.schedule.clone()));
        schedule.is_some_and(|schedule| {
            let is_refused =
                matches!(schedule.stopped, Some(CollectionStop::Pressure | CollectionStop::PressureUnavailable));
            is_refused || schedule.past_load
        })
    }
    /// Each waiting group once, whatever the number of its lost reads.
    fn waiting_groups(&self, now: Instant) -> BTreeMap<String, WaitingGroup> {
        let mut groups = BTreeMap::new();
        for GroupWait { group, waited: held, next, resumes, .. } in self.waits(now) {
            let next_check = next.unwrap_or_default();
            let group = groups.entry(group).or_insert(WaitingGroup { held, next_check, resumes });
            group.held = group.held.max(held);
            group.next_check = group.next_check.min(next_check);
            group.resumes = group.resumes.zip(resumes).map(|(one, other)| one.max(other));
        }
        groups
    }
    fn schedule(&mut self, target: &str, schedule: &str, connection: &str) -> Option<&mut Schedule> {
        self.schedules
            .get_mut(&(target.to_owned(), schedule.to_owned()))
            .filter(|schedule| schedule.connection == connection)
    }

    fn record_failure(&mut self, operation: &'static str, diagnostic: Option<&ErrorDiagnostic>) {
        if let Some(diagnostic) = diagnostic {
            let labels = FailureLabels {
                operation,
                locator: diagnostic.locator().map(|place| place.to_string()).unwrap_or_default(),
                class: diagnostic.class.map_or("", |class| class.label()),
                storage_code: diagnostic.class.and_then(FailureClass::storage_code),
            };
            let full = self.failure_diagnostics.len() >= MAX_FAILURE_DIAGNOSTICS;
            let count = match self.failure_diagnostics.entry(labels) {
                std::collections::btree_map::Entry::Occupied(entry) => entry.into_mut(),
                std::collections::btree_map::Entry::Vacant(entry) if !full => entry.insert(0),
                std::collections::btree_map::Entry::Vacant(_) => &mut self.failure_diagnostics_overflow,
            };
            *count = count.saturating_add(1);
        }
    }
}
/// How a value without fields is written in an event, which is also its label here.
fn word(value: impl serde::Serialize) -> Result<String> {
    match serde_json::to_value(value) {
        Ok(serde_json::Value::String(word)) => Ok(word),
        _ => Err(locate_error!(DeliveryProblem::Integrity.error())),
    }
}
/// A database and its pool can use one connection and have a schedule of the same name, so the target tells them apart.
fn labels(connection: &str, (target, schedule): &(String, String)) -> String {
    let (connection, target, schedule) = (label(connection), label(target), label(schedule));
    format!("connection=\"{connection}\",target=\"{target}\",schedule=\"{schedule}\"")
}
/// This name as the value of a label, without a password that somebody put into it.
fn label(name: &str) -> String {
    without_secrets(name).replace('\\', "\\\\").replace('"', "\\\"").replace('\n', "\\n")
}
/// Counted from the end of the capture for every owner, so the ages of one capture line up.
fn write_oldest(body: &mut impl std::io::Write, owner: &str, waits: &str, oldest: Option<i64>) -> Result<()> {
    let Some(oldest) = oldest else { return Ok(()) };
    let elapsed = crate::clock::now().timestamp_millis().saturating_sub(oldest);
    let age = elapsed.max(0) / 1000;
    writeln!(body, "culprit_collector_{owner}_oldest_{waits}_clock_ahead {}", u8::from(elapsed < 0))
        .map_err(|_| locate_error!(metric_error()))?;
    writeln!(body, "culprit_collector_{owner}_oldest_{waits}_age_seconds {age}")
        .map_err(|_| locate_error!(metric_error()))
}
fn write_quarantines(body: &mut impl std::io::Write, owner: &str, counts: &QuarantineCounts) -> Result<()> {
    for (rule, count) in counts
        .by_rule
        .iter()
        .map(|(rule, count)| (rule.to_string(), *count))
        .chain([("unknown".into(), counts.unknown), ("overflow".into(), counts.overflow)])
    {
        writeln!(body, "culprit_collector_quarantined_current{{owner=\"{owner}\",rule=\"{rule}\"}} {count}")
            .map_err(|_| locate_error!(metric_error()))?;
    }
    Ok(())
}

fn metric_error() -> culprit_model::Error {
    DeliveryProblem::Capacity.error()
}
