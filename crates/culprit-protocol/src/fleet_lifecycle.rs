//! Portable fleet and enrollment results. Native scheduling and authorization stay with the host.
use crate::collector_fleet::MissingIdentity;
use culprit_model::{
    CaptureIdentity, DatabaseIdentity, ErrorCode, Result, SourceState, StateSourceCoverage, UnplacedAnswer,
    coverage::HiddenStart,
    error::{ErrorDiagnostic, SourceRefusal},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

use crate::{CollectionStatus, QuarantineCounts, TelemetryRange};

/// The health reporter needs only the configured labels, and how long a schedule may be silent.
pub struct FleetHealthSchedule<'a> {
    pub target: &'a str,
    pub connection: &'a str,
    pub admission_group: &'a str,
    pub schedule: &'a str,
    /// Whether new incidents show in what it reads.
    pub finds_incidents: bool,
    pub longest_silence: std::time::Duration,
}

/// A validated retry that is not yet due when the scheduler reopens its journal.
/// It carries no evidence of a source attempt in the new process.
#[derive(Clone, Copy, Debug)]
pub struct FleetScheduleRetry<'a> {
    pub target: &'a str,
    pub schedule: &'a str,
    pub connection: &'a str,
    pub remaining: std::time::Duration,
}

pub trait FleetHealthInventory {
    fn visit_health_schedules(
        &self,
        shard: &str,
        require_schedules: bool,
        visit: &mut dyn FnMut(FleetHealthSchedule<'_>) -> Result<()>,
    ) -> Result<()>;
}

#[derive(Clone)]
pub struct OutboxHealthSample {
    pub limits: crate::OutboxLimits,
    pub charged_bytes: u64,
    pub captures: u32,
    /// Finished captures that no archive has yet, and when the oldest of them ended.
    pub unarchived: u32,
    pub oldest_unarchived_ms: Option<i64>,
    /// Each pending receipt reserves one additional capture slot.
    pub connection_controls_pending: u32,
    pub source_debts: u32,
    pub unconfirmed_sources: u32,
    pub unfinished: u32,
    pub quarantine_rules: QuarantineCounts,
    /// For each connection, how many kinds of saved capture its analyses miss because the outbox needed the room.
    pub dropped_context: BTreeMap<String, u32>,
}

pub trait OutboxHealthStatus {
    fn health_sample(&self) -> OutboxHealthSample;
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct FleetCollectionEvent {
    pub target: String,
    pub connection: String,
    pub schedule: String,
    pub work: FleetWork,
    pub status: CollectionStatus,
    /// Qualified native snapshot population, separate from capture/publication success. None is unknown.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub native_coverage: Option<SourceState>,
    /// The sources of a complete capture that couldn't be read, or only in part because the login lacks a right or because
    /// a server writes its log in a way that Culprit can't use. Each has its reason. The others have their rows.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<StateSourceCoverage>>", optional)]
    pub unavailable_sources: Vec<StateSourceCoverage>,
    /// The lists of what a schema has, of a complete capture, that a limit ended before their last row. No check judges
    /// them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<StateSourceCoverage>>", optional)]
    pub cut_lists: Vec<StateSourceCoverage>,
    /// What this activity poll couldn't read about the server. Without it no session can be followed to the next
    /// poll, so the poll keeps its rows but opens no session incident.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub untracked_sessions: Option<UntrackedSessions>,
    /// The server hid only when it was started. The sessions of this activity poll are followed all the same, but a restart
    /// between two polls can stay unseen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub hidden_start: Option<Box<HiddenStart>>,
    /// How many query texts and plans the server didn't deliver in time although each was asked for alone. They rest before
    /// the next try. Only a query history knows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub resting_definitions: Option<u32>,
    pub capture: Option<CaptureIdentity>,
    pub error_code: Option<ErrorCode>,
    /// Observed failure diagnostics. Invalid incoming locators become unknown and retry delays are capped.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub diagnostic: Option<ErrorDiagnostic>,
    /// Work that didn't finish, or whose next turn comes later than its schedule says, may start again after this time at
    /// the earliest. Other reads of its server can come first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub next_allowed_seconds: Option<u32>,
    /// Failed or missed work remains visible even when no rows arrived at a destination.
    pub gap: Option<TelemetryRange>,
    /// Only on an attempt that was refused. Until the next one, the incidents record the reason without an attempt.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub refused_followup: Option<RefusedFollowup>,
    /// From the poll that first saw the live request to the first statement of the first read about it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub followup_delay_ms: Option<u64>,
    /// It is complete because it had waited too long already, and its server is still too busy for it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[ts(as = "Option<bool>", optional)]
    pub past_load: bool,
    pub times: WorkTimes,
}

impl FleetCollectionEvent {
    /// The server answered that it doesn't have what this read asks for. The read is complete with that, and nobody asks
    /// again before the server has changed.
    pub fn is_not_offered(&self) -> bool {
        self.diagnostic.as_ref().is_some_and(ErrorDiagnostic::is_not_offered)
    }

    /// What somebody has to set up before this read has anything to do. The read is complete with that too, and the
    /// collector asks again now and then.
    pub fn not_set_up(&self) -> Option<&SourceRefusal> {
        self.diagnostic.as_ref().and_then(ErrorDiagnostic::not_set_up)
    }
}

/// Where the time of one piece of scheduled work went, in milliseconds. The parts follow each other. One that the work
/// didn't reach is left out.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[ts(export)]
pub struct WorkTimes {
    /// From when it was due until its pool had rested, or until it started although the rest wasn't over. Left out if the
    /// pool didn't rest any more by then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub rested: Option<PoolRest>,
    /// From when it could have started until its turn.
    #[ts(type = "number")]
    pub waited_ms: u64,
    /// What the collector did between the work before this one and its turn: the analysis of what came in, and the search
    /// for the questions that it raises.
    #[ts(type = "number")]
    pub analysis_ms: u64,
    /// Until its admission was saved. The evidence of a question is read here.
    #[ts(type = "number")]
    pub prepared_ms: u64,
    /// Until its first statement. This has the last writes to the collector's own disk, and signing in.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub started_ms: Option<u64>,
    /// Until the source was closed.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub source_ms: Option<u64>,
    /// Until its rows and its schedule were safe on the collector's own disk.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional, type = "number")]
    pub stored_ms: Option<u64>,
}

impl WorkTimes {
    /// Every part that the work reached, with the name that the metrics have for it.
    pub fn parts(&self) -> impl Iterator<Item = (&'static str, u64)> {
        [
            ("rested", self.rested.map(|rest| rest.ms)),
            ("waited", Some(self.waited_ms)),
            ("analysis", Some(self.analysis_ms)),
            ("prepared", Some(self.prepared_ms)),
            ("started", self.started_ms),
            ("source", self.source_ms),
            ("stored", self.stored_ms),
        ]
        .into_iter()
        .filter_map(|(part, milliseconds)| Some((part, milliseconds?)))
    }
}

/// The rest that a pool owed after an earlier read when this work was due.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct PoolRest {
    /// How long this work waited for it.
    #[ts(type = "number")]
    pub ms: u64,
    /// So much was left when this work started. The pool rests for as long after it, on top of the rest that it asks for
    /// itself. Only the first question about what a poll has just found starts before the rest is over.
    #[ts(type = "number")]
    pub postponed_ms: u64,
    pub reason: RestReason,
}

/// What made a pool rest after a read for as long as it did.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, Default, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum RestReason {
    /// The fixed pause: two seconds after most reads, and a minute after a question, a failure or a heavy read.
    #[default]
    Pause,
    /// The read itself took this long.
    Duration,
    Statements,
    Bytes,
    /// The CPU time that the read used on the server.
    Cpu,
    LogicalReads,
    /// Urgent reads have used the work that the whole pool can bring forward.
    PoolAllowance,
}

/// Why no session of an activity poll can be followed to the next one.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct UntrackedSessions {
    pub missing: MissingIdentity,
    /// What the server left empty, if the engine's reader said so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub answer: Option<UnplacedAnswer>,
}

/// The source refused the scheduled follow-up, because the login lacks a right or because the server doesn't support it.
/// It rests on this connection, in the second case no longer than until the server restarts. Then it is asked again.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct RefusedFollowup {
    pub rest_hours: u32,
    /// What stays unknown when the login lacks a right, and what is known all the same. The diagnostic names the right.
    pub missing_right: Option<String>,
    /// The same reason as at the attempt before, so a log has nothing new to say.
    pub repeated: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum FleetWork {
    DiscoverIntervals,
    ReadDefinitions,
    Capture,
    SkipCommitted,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum FleetGapReason {
    BackfillLimit,
    NativeRetention,
    /// Every try failed until the collector no longer went back that far.
    ReadFailed,
    /// The source said at that time that it doesn't record.
    NotRecorded,
    /// The source has no interval for that time, and nobody knows why.
    NoInterval,
}

/// Bounds identify work whose coverage is missing or incomplete, not a fabricated count of lost native events.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct FleetGap {
    pub id: String,
    pub target: String,
    pub connection: String,
    pub schedule: String,
    pub range: TelemetryRange,
    pub reason: FleetGapReason,
    pub recorded_at: String,
    pub capture: Option<CaptureIdentity>,
}

/// A saved connection leads to another database than the one that its progress belongs to. Nothing is read from it until
/// somebody says that this is right.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ChangedDatabase {
    pub target: String,
    pub connection: String,
    pub expected: DatabaseIdentity,
    pub found: DatabaseIdentity,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct FleetGapPage {
    pub gaps: Vec<FleetGap>,
    /// Monotonic local insertion position. New gaps cannot be lost behind a hash-sorted cursor.
    pub cursor: String,
    pub more: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default)]
#[ts(export)]
pub struct FleetSummary {
    pub attempts: u32,
    pub complete: u32,
    pub incomplete: u32,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum MonitoringGapReason {
    /// Nothing of the target is read until somebody corrects its saved connection.
    ConnectionUnusable,
    Undeclared,
    Unqualified,
    MissingApproval,
    AdmissionUnsupported,
    RequiresSelectedTarget,
    AdditionalWorkUnqualified,
    InfeasibleCadence,
    ScheduleCapacity,
    ConflictingSchedule,
    SharedOwnerAlreadyScheduled,
    SharedAdmissionConflict,
    Capacity,
    /// The server was asked, and it is healthy, but this read isn't one that it answers.
    Refused,
    /// Some troubles of this server are only in its log, and nobody has named the files of it.
    LogNotRead,
}

/// Configured names, and why a connection can't be used. Native proof, SQL and credentials never enter enrollment
/// output.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct MonitoringGap {
    pub target: String,
    pub recipe_id: Option<String>,
    pub reason: MonitoringGapReason,
    /// What is wrong with the saved connection, why the server refuses this read, or what only the log of the server shows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub cause: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct MonitoringScheduleSummary {
    pub target: String,
    pub recipe_id: String,
    pub every_seconds: u32,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct MonitoringEnrollmentSummary {
    pub assigned_targets: u32,
    pub explicit_schedules: u32,
    pub automatic: Vec<MonitoringScheduleSummary>,
    pub gaps: Vec<MonitoringGap>,
    pub omitted_gaps: u32,
}
