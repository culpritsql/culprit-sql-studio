//! Portable outbox limits, lifecycle, replay and recovery status.
use crate::DiagnosisRefusal;
use culprit_model::{
    CaptureIdentity,
    error::{DatabaseFailure, SourceRefusal},
    error_detail::CollectionStop,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use ts_rs::TS;

const MIN_OUTBOX_BYTES: u64 = 1024 * 1024;
const MAX_OUTBOX_BYTES: u64 = 1024 * 1024 * 1024 * 1024;
const MAX_OUTBOX_CAPTURES: u32 = 10_000;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct OutboxLimits {
    /// Payloads, manifests, reservations and what the journal keeps about them.
    #[ts(type = "number")]
    pub max_bytes: u64,
    pub max_captures: u32,
}
impl OutboxLimits {
    pub fn is_valid(&self) -> bool {
        (MIN_OUTBOX_BYTES..=MAX_OUTBOX_BYTES).contains(&self.max_bytes)
            && (1..=MAX_OUTBOX_CAPTURES).contains(&self.max_captures)
    }
}
impl Default for OutboxLimits {
    fn default() -> Self {
        Self { max_bytes: 1024 * 1024 * 1024, max_captures: 8192 }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum OutboxCaptureState {
    Capturing,
    Ready,
    /// A verified remote commit authorizes removal; recovery finishes an interrupted local deletion.
    Evicting,
    Incomplete,
    Interrupted,
    Quarantined,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub enum SourceWorkState {
    NotStarted,
    Active,
    Quiescent,
    Unconfirmed,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default)]
#[ts(export)]
pub struct OutboxRecovery {
    pub committed: u32,
    pub interrupted: u32,
    pub quarantined: u32,
    pub quarantine_details: Vec<QuarantinedCapture>,
    pub quarantine_rules: crate::QuarantineCounts,
    pub omitted_quarantine_details: u32,
    pub source_debts: u32,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct QuarantinedCapture {
    pub observation_id: String,
    /// As the queue knows it, so that its status can be searched for it.
    pub connection: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub rule: Option<culprit_model::error::NamedRule>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct OutboxReplay {
    pub capture: CaptureIdentity,
    pub batches: u32,
    #[ts(type = "number")]
    pub bytes: u64,
    pub directory_synced: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(rename = "OutboxEntryFields", export_to = "protocol/")]
pub struct OutboxEntry<Req> {
    pub capture: CaptureIdentity,
    pub connection: String,
    pub request: Req,
    pub state: OutboxCaptureState,
    pub source_work: SourceWorkState,
    #[ts(type = "number")]
    pub charged_bytes: u64,
    pub problem: Option<culprit_model::error_detail::OutboxProblem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub quarantine_rule: Option<culprit_model::error::NamedRule>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub quarantined_at: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(rename = "OutboxStatusFields", export_to = "protocol/")]
pub struct OutboxStatus<Req> {
    pub outbox_id: String,
    pub limits: OutboxLimits,
    pub captures: u32,
    pub ready: u32,
    /// Finished captures that no archive has yet.
    pub unarchived: u32,
    /// When the oldest of them ended, on the collector's clock.
    #[ts(type = "number | null")]
    pub oldest_unarchived_ms: Option<i64>,
    pub quarantine_rules: crate::QuarantineCounts,
    pub source_debts: u32,
    /// Unconfirmed native shutdowns, distinct from work currently owned by a running capture.
    pub unconfirmed_sources: u32,
    pub unfinished: u32,
    /// Actual baseline attempts waiting for their canonical collector-only connection record.
    pub connection_controls_pending: u32,
    #[ts(type = "number")]
    pub charged_bytes: u64,
    /// For each connection, how many kinds of saved capture its analyses miss because the outbox needed the room.
    pub dropped_context: BTreeMap<String, u32>,
    /// The stages of the collector whose work on these captures failed.
    pub failed_work: Vec<FailedStage>,
    /// The databases that the collector hadn't read for a while when it looked last, or only in part. The worst come first,
    /// and among those the longest.
    pub unread: Vec<UnreadDatabase>,
    /// The pools that rested when the collector looked last, because two of their databases gave no answer.
    pub resting_pools: Vec<RestingPool>,
    pub entries: Vec<OutboxEntry<Req>>,
    pub next_cursor: Option<String>,
}

impl<Req> OutboxStatus<Req> {
    pub fn held(&self) -> HeldCaptures {
        HeldCaptures { unconfirmed: self.unconfirmed_sources, quarantined: self.quarantine_rules.total() }
    }
}

/// What failed in one stage of the collector's own work.
#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[ts(export)]
pub struct FailedStage {
    /// The word that `/ready` and `/metrics` have for it.
    pub stage: String,
    /// The place in the code at which every piece fails now. Nothing is given up then.
    pub broken: Option<String>,
    /// It's broken because its work takes longer than it may. So no code is wrong, but this machine is too slow for it.
    pub out_of_time: bool,
    /// How many are to be tried again.
    pub resting: u32,
    pub given_up_today: u32,
    /// Since this machine keeps the list.
    #[ts(type = "number")]
    pub given_up: u64,
    /// One that is to be tried again, or the newest that was given up.
    pub example: Option<FailedPiece>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct FailedPiece {
    pub piece: String,
    /// The database that it is about, and when its sample was read. None if it is about no sample, or if it is damaged and
    /// doesn't say it.
    pub connection: Option<String>,
    pub read_at: Option<String>,
    /// The place in the code at which it failed last.
    pub rule: String,
}

/// What the collector should have read of a database and hasn't for a while. Each database is there once, with the worst.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct UnreadDatabase {
    /// A database and the pool that it is in can use one connection, each with a target of its own.
    pub target: String,
    pub connection: String,
    pub missing: MissingRead,
    /// Whether nobody would notice a new incident there because of it. If only sources are missing, that holds for the
    /// incidents that only show there.
    pub incidents_unseen: bool,
    /// When that was last read, or when the collector began to, on the clock of its machine.
    #[ts(type = "number")]
    pub since_ms: i64,
    /// None if nobody knows a reason.
    pub cause: Option<UnreadCause>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum MissingRead {
    /// Nothing at all has been read.
    Everything,
    /// The reads are answered, but nothing of the last polls could be used. So its open incidents stand still, and no new
    /// one opens.
    Diagnoses,
    /// The read that looks for incidents. Another one was answered.
    Incidents,
    /// The server has more for these sources than one statement may go over, or it answers too slowly. Everything else is
    /// there.
    Sources(Vec<String>),
}

/// Nothing is read from this pool. When its rest is over, one database is asked first, and the others follow only when it
/// answers.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
pub struct RestingPool {
    pub pool: String,
    /// On the clock of the collector's machine.
    pub since: String,
    /// The connections of the two databases that gave no answer, the first one first.
    pub databases: [String; 2],
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "data", rename_all = "kebab-case")]
#[ts(export)]
pub enum UnreadCause {
    /// Its saved settings are wrong, so no server is asked.
    Unusable,
    /// Its server refuses the read.
    Refused(SourceRefusal),
    /// The outbox has no room for what a read would bring.
    OutboxFull,
    /// The server accepted no connection when the last read was tried.
    NoConnection {
        /// On the clock of the collector's machine.
        #[ts(type = "number")]
        tried_ms: i64,
    },
    /// Why no read may start, or why the last one ended early.
    Stopped {
        stop: CollectionStop,
        /// What went wrong in the database, if somebody could tell.
        failure: Option<DatabaseFailure>,
    },
    /// Why nothing of the last poll was used.
    Unused { why: DiagnosisRefusal },
}

/// A quarantined capture that an operator gave up.
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct DiscardedQuarantine {
    pub observation_id: String,
    pub quarantine_rule: Option<culprit_model::error::NamedRule>,
    pub quarantined_at: Option<String>,
}

/// Captures that keep their slot until an operator decides about them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct HeldCaptures {
    /// Nobody knows whether their database work has stopped.
    pub unconfirmed: u32,
    /// Their files failed an integrity check.
    pub quarantined: u32,
}

/// An input whose saved history moves on during every analysis. The later inputs of its database wait for it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaleInput {
    pub moved: Option<culprit_model::error::NamedRule>,
    /// When its capture ended. Unknown for an input that was restored without one.
    pub collected_until_ms: Option<i64>,
}

impl<Req> crate::OutboxHealthStatus for OutboxStatus<Req> {
    fn health_sample(&self) -> crate::OutboxHealthSample {
        crate::OutboxHealthSample {
            limits: self.limits.clone(),
            charged_bytes: self.charged_bytes,
            captures: self.captures,
            unarchived: self.unarchived,
            oldest_unarchived_ms: self.oldest_unarchived_ms,
            connection_controls_pending: self.connection_controls_pending,
            source_debts: self.source_debts,
            unconfirmed_sources: self.unconfirmed_sources,
            unfinished: self.unfinished,
            quarantine_rules: self.quarantine_rules.clone(),
            dropped_context: self.dropped_context.clone(),
        }
    }
}
