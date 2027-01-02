//! What a read of blocked sessions holds, and what an engine declares about its own locks.

use culprit_model::{
    Profile,
    i18n::ReportText,
    profile::{ClassifiedLockKind, SessionActivity},
    reports::dashboard::TileStatus,
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::activity::{ActivityWaitOwner, LockWait};
use crate::{Session, derived_diagnosis::DerivedCase};

mod client;
mod earlier_texts;
mod long_runs;
pub mod output;
pub mod own_lock;
pub mod queue;
mod recorded;
mod recurring;
mod seen;
mod shortage;
mod spoken_for;
mod waits;
mod watches;
pub use client::{ClientWait, KnownClient};
pub use earlier_texts::{EarlierTexts, MAX_EARLIER_READS};
pub use long_runs::{
    LongRequest, LongRun, LongRuns, MAX_LISTED_RUNS, MAX_LONG_REQUESTS, MAX_RUN_KEYS, SameWait, UsualRun, UsualRunOf,
};
pub use recorded::RecordedCrowd;
pub use recurring::{
    Contended, EndedCase, MAX_ENDED_CASES, MAX_PAUSING_REQUESTS, MAX_SHORT_WAITS, PausingRequest, PollWatch,
    ShortWaits, StillRequest, UnmeasuredWait, WaitCrowd, WaitRecurrence, WatchMark,
};
pub use seen::{MAX_SEEN_WAITS, SeenWait, SeenWaits, ShortWait};
pub use shortage::LiveShortage;
pub use spoken_for::{CaseLink, KnownBy, MAX_SPOKEN_FOR, SampledWait, SpokenFor};
pub use waits::{SeenQueue, WaitHead, WaitNode, WaitPlace, WaitPosition};
pub use watches::{MAX_WATCHES, MAX_WATCHES_BYTES, PollWatches, REMEMBERED_HOURS};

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
    /// Waits for a lock itself, and the read doesn't say for whom. It may hold what the others wait for, or only be ahead
    /// of them in the queue.
    Waiting,
    /// Connected, not running anything, no transaction age known.
    Idle,
    /// Session context is hidden, repeated or lacks native owner continuity.
    Unknown,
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
    /// How somebody finds and ends a prepared transaction. `None` if this engine has none.
    fn prepared_transaction_advice(&self) -> Option<String>;
    fn reader_lock_advice(&self) -> Option<String>;
    /// How far apart two start times can lie and still be the same moment, because the server rounds them.
    fn start_times_round_to_ms(&self) -> u64;
    /// Whether a session can hold the lock that somebody waits for without a transaction.
    fn lock_can_belong_to_session(&self, wait_type: Option<&str>, resource: Option<&str>) -> bool;
    /// Whether this text is one statement. A client can send several of them together.
    fn is_one_statement(&self, text: &str) -> bool;
}

impl BlockingClassifier for Profile {
    fn session_wait_reports_lock_type(&self) -> bool {
        Profile::session_wait_reports_lock_type(self)
    }

    fn classify_head_state(&self, state: &str, has_transaction_ms: bool) -> HeadKind {
        match self.session_activity(state, has_transaction_ms) {
            SessionActivity::IdleInTransaction => HeadKind::IdleInTransaction,
            SessionActivity::Idle => HeadKind::Idle,
            SessionActivity::Running => HeadKind::Running,
            SessionActivity::Unknown => HeadKind::Unknown,
        }
    }

    fn classify_lock(
        &self,
        wait_type: Option<&str>,
        mode: Option<&str>,
        resource: Option<&str>,
    ) -> Option<ClassifiedLockKind> {
        self.classify_blocking_lock(wait_type, mode, resource)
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

    fn prepared_transaction_advice(&self) -> Option<String> {
        Profile::prepared_transaction_advice(self)
    }

    fn reader_lock_advice(&self) -> Option<String> {
        Profile::reader_lock_advice(self)
    }

    fn start_times_round_to_ms(&self) -> u64 {
        Profile::start_times_round_to_ms(self)
    }

    fn lock_can_belong_to_session(&self, wait_type: Option<&str>, resource: Option<&str>) -> bool {
        Profile::lock_can_belong_to_session(self, wait_type, resource)
    }

    fn is_one_statement(&self, text: &str) -> bool {
        culprit_model::sql::single_statement_for_grammar(text, self.grammar()).is_ok()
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
    /// What blocks when it is a transaction that no session holds: "Prepared transaction". `session` is then the
    /// engine's marker for it, such as PostgreSQL's 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub transaction: Option<String>,
    /// The captured session context qualified for this node. Hidden, repeated or known-unqualified identities
    /// retain their topology without borrowing SQL, client details or action eligibility from an independent row.
    pub context: Option<Session>,
    /// The lock this session waits for; `None` for the head.
    pub lock: Option<LockWait<Native>>,
    /// That lock in words: "an update lock on shop.orders".
    #[ts(as = "Option<String>")]
    pub waits_for: Option<ReportText>,
    pub children: Vec<BlockNode<Native>>,
}

impl<Native> BlockNode<Native> {
    /// Everyone who waits for this one, directly or through others. Somebody who waits for two of them is there twice.
    pub fn descendants(&self) -> Vec<&Self> {
        self.children.iter().flat_map(|child| std::iter::once(child).chain(child.descendants())).collect()
    }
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
    #[ts(as = "String")]
    pub headline: ReportText,
    /// What this kind of head usually means and what to do, in plain language.
    #[ts(as = "String")]
    pub advice: ReportText,
    pub tree: BlockNode<Native>,
    /// Who is responsible, by the same rules as in an incident. An incident that shows this chain has its own answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub case: Option<Box<DerivedCase>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct Blocking<Native> {
    /// The most urgent chain first: by status, then by the longest wait, then by how many wait.
    pub chains: Vec<BlockingChain<Native>>,
    /// Distinct session identities waiting on another session, across all chains.
    pub waiting: u32,
    /// What a reader has to know before the chains, such as that their locks are from an earlier list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub note: Option<ReportText>,
}

#[cfg(test)]
mod tests {
    use super::BlockNode;

    fn node(session: &str, children: Vec<BlockNode<()>>) -> BlockNode<()> {
        BlockNode {
            key: session.into(),
            session: session.into(),
            owner: None,
            transaction: None,
            context: None,
            lock: None,
            waits_for: None,
            children,
        }
    }

    #[test]
    fn everyone_behind_a_blocker_is_found_at_every_depth() {
        let head = node("1", vec![node("2", vec![node("3", vec![])]), node("4", vec![])]);
        let sessions = |node: &BlockNode<()>| -> Vec<String> {
            node.descendants().into_iter().map(|node| node.session.clone()).collect()
        };
        assert_eq!(sessions(&head), ["2", "3", "4"]);
        assert!(sessions(&head.children[1]).is_empty());
    }
}
