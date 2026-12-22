//! What a read of blocked sessions holds, and what an engine declares about its own locks.

use culprit_model::profile::blocking_codes;
use culprit_model::{Profile, reports::dashboard::TileStatus};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::Session;
use crate::activity::{ActivityWaitOwner, LockWait};

pub mod output;
pub mod queue;

/// The authenticated owner and stream membership are established when the native frame is opened.
/// Only a settled original and complete read can support additional same-point lock conclusions.
pub struct BlockingFrame<'a, Row> {
    pub index: &'a crate::activity::ActivityIndex<'a, Row>,
    pub scope_id: &'a str,
    pub qualified: bool,
    pub read_complete: bool,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum HeadKind {
    /// Holds a transaction open and sends nothing: the classic cause.
    IdleInTransaction,
    /// Still running a statement while holding locks.
    Running,
    /// Connected, not running anything, no transaction age known.
    Idle,
    /// Session context is hidden, repeated or lacks native owner continuity.
    Unknown,
}

/// Scope modifier for a classified lock mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LockScope {
    None,
    InsertIntention,
    Gap,
    Row,
    Table,
}

impl LockScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::InsertIntention => "insert_intention",
            Self::Gap => "gap",
            Self::Row => "row",
            Self::Table => "table",
        }
    }

    fn from_code(code: u8) -> Self {
        match code {
            blocking_codes::SCOPE_INSERT_INTENTION => Self::InsertIntention,
            blocking_codes::SCOPE_GAP => Self::Gap,
            blocking_codes::SCOPE_ROW => Self::Row,
            blocking_codes::SCOPE_TABLE => Self::Table,
            _ => Self::None,
        }
    }
}

/// The lock an engine recognized. Checks puts it into words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ClassifiedLockKind {
    Exclusive(LockScope),
    Shared(LockScope),
    IntentExclusive(LockScope),
    IntentShared(LockScope),
    Update(LockScope),
    IntentUpdate,
    SharedAndIntent,
    SchemaStability,
    SchemaChange,
    BulkLoad,
    KeyRange,
    Row,
    TableWideExclusive,
    Any,
    Named(String),
    NamedMode(String),
}

impl ClassifiedLockKind {
    fn from_code(code: u8, scope: u8, label: Option<String>) -> Option<Self> {
        let scope = LockScope::from_code(scope);
        Some(match code {
            blocking_codes::LOCK_EXCLUSIVE => Self::Exclusive(scope),
            blocking_codes::LOCK_SHARED => Self::Shared(scope),
            blocking_codes::LOCK_INTENT_EXCLUSIVE => Self::IntentExclusive(scope),
            blocking_codes::LOCK_INTENT_SHARED => Self::IntentShared(scope),
            blocking_codes::LOCK_UPDATE => Self::Update(scope),
            blocking_codes::LOCK_INTENT_UPDATE => Self::IntentUpdate,
            blocking_codes::LOCK_SHARED_AND_INTENT => Self::SharedAndIntent,
            blocking_codes::LOCK_SCHEMA_STABILITY => Self::SchemaStability,
            blocking_codes::LOCK_SCHEMA_CHANGE => Self::SchemaChange,
            blocking_codes::LOCK_BULK_LOAD => Self::BulkLoad,
            blocking_codes::LOCK_KEY_RANGE => Self::KeyRange,
            blocking_codes::LOCK_ROW => Self::Row,
            blocking_codes::LOCK_TABLE_WIDE_EXCLUSIVE => Self::TableWideExclusive,
            blocking_codes::LOCK_ANY => Self::Any,
            blocking_codes::LOCK_NAMED => Self::Named(label?),
            blocking_codes::LOCK_NAMED_MODE => Self::NamedMode(label?),
            _ => return None,
        })
    }
}

/// Engine-supplied classification of native session states, lock waits, and prevention advice.
///
/// [`Profile`] implements this from the engine's declared blocking hooks.
/// Additional engines can supply their own implementation without editing any portable crate.
pub trait BlockingClassifier {
    fn session_wait_reports_lock_type(&self) -> bool;
    fn classify_head_state(&self, state: &str, has_transaction_ms: bool) -> HeadKind;
    fn classify_lock(
        &self,
        wait_type: Option<&str>,
        mode: Option<&str>,
        resource: Option<&str>,
    ) -> Option<ClassifiedLockKind>;
    fn is_lock_wait_type(&self, wait_type: &str) -> bool;
    fn is_reader_lock_wait(&self, wait_type: &str) -> bool;
    fn idle_in_transaction_prevention_advice(&self) -> String;
    fn reader_lock_advice(&self) -> Option<String>;
}

impl BlockingClassifier for Profile {
    fn session_wait_reports_lock_type(&self) -> bool {
        Profile::session_wait_reports_lock_type(self)
    }

    fn classify_head_state(&self, state: &str, has_transaction_ms: bool) -> HeadKind {
        use culprit_model::profile::SessionActivity;
        match self.session_activity(state, has_transaction_ms) {
            SessionActivity::IdleInTransaction => HeadKind::IdleInTransaction,
            SessionActivity::Idle => HeadKind::Idle,
            SessionActivity::Running => HeadKind::Running,
        }
    }

    fn classify_lock(
        &self,
        wait_type: Option<&str>,
        mode: Option<&str>,
        resource: Option<&str>,
    ) -> Option<ClassifiedLockKind> {
        let (code, scope, label) = self.classify_blocking_lock_code(wait_type, mode, resource)?;
        ClassifiedLockKind::from_code(code, scope, label)
    }

    fn is_lock_wait_type(&self, wait_type: &str) -> bool {
        Profile::is_lock_wait_type(self, wait_type)
    }

    fn is_reader_lock_wait(&self, wait_type: &str) -> bool {
        Profile::is_reader_lock_wait(self, wait_type)
    }

    fn idle_in_transaction_prevention_advice(&self) -> String {
        Profile::idle_in_transaction_prevention_advice(self)
    }

    fn reader_lock_advice(&self) -> Option<String> {
        self.reader_lock_rcsi_advice()
    }
}

/// One blocked session (or the head) and who waits behind it.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct BlockNode<Native> {
    /// Stable graph identity for algorithms and consumer keys. `session` is display data and is not unique across
    /// unresolved/known generations or session/transaction owner roles in one retained frame.
    pub key: String,
    pub session: String,
    /// Native session/transaction relationship when this graph comes from a typed retained Activity frame.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub owner: Option<ActivityWaitOwner>,
    /// The captured session context qualified for this node. Hidden, repeated or known-unqualified identities
    /// retain their topology without borrowing SQL, client details or action eligibility from an independent row.
    pub context: Option<Session>,
    /// The lock this session waits for; `None` for the head.
    pub lock: Option<LockWait<Native>>,
    /// That lock in words: "an update lock on shop.orders".
    pub waits_for: Option<String>,
    pub children: Vec<BlockNode<Native>>,
}

/// Everyone waiting, directly or through others, on one head blocker.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct BlockingChain<Native> {
    pub head: String,
    pub head_kind: HeadKind,
    /// How long the head has been idle (idle heads) or running (running heads).
    pub head_ms: Option<f64>,
    /// Age of the head's open transaction.
    pub transaction_ms: Option<f64>,
    /// Distinct session identities waiting behind the head, directly or through others.
    pub waiters: u32,
    pub longest_wait_ms: Option<f64>,
    /// How urgent this chain is: `info`, `watch` or `bad`.
    pub status: TileStatus,
    /// The wait most of the head's direct waiters report, e.g. `LCK_M_X` or `Lock: transactionid`.
    pub wait_type: Option<String>,
    /// The lock most of the head's direct waiters want.
    pub lock: Option<LockWait<Native>>,
    /// One sentence: who, for how long, how many wait, on what.
    pub headline: String,
    /// What this kind of head usually means and what to do, in plain language.
    pub advice: String,
    pub tree: BlockNode<Native>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Blocking<Native> {
    /// Biggest chain first.
    pub chains: Vec<BlockingChain<Native>>,
    /// Distinct session identities waiting on another session, across all chains.
    pub waiting: u32,
}
