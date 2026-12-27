//! A native blocking owner at one observation, including its qualified current request population.
use super::{ActivityFrameEntry, ActivityWaitOwner};
use crate::read_metrics::ReadCost;
use culprit_model::{ActivityKey, Counter, NativeIdentity};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub const MAX_ACTIVITY_LOCK_RESOURCES: usize = 64;

/// The lock a waiting session asked for and didn't get.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct LockWait<Native> {
    /// The waiting session.
    pub session: String,
    /// The lock mode it asked for, as the engine names it: `X`, `U`, `S`, `ShareLock`, `X,REC_NOT_GAP`.
    pub mode: Option<String>,
    /// What is locked: `KEY`, `PAGE`, `OBJECT`, `transactionid`, `RECORD`, `TABLE`.
    pub resource: Option<String>,
    /// `schema.table`, when the engine can tell.
    pub object: Option<String>,
    pub index: Option<String>,
    /// Original native lock point, independent of object labels and of the SQL that acquired a holder's lock.
    pub native: Option<Box<Native>>,
}

impl<Native> Default for LockWait<Native> {
    fn default() -> Self {
        Self { session: String::new(), mode: None, resource: None, object: None, index: None, native: None }
    }
}

impl<Native> LockWait<Native> {
    pub fn map_native<Bound>(self, bind: impl FnOnce(Native) -> Bound) -> LockWait<Bound> {
        LockWait {
            session: self.session,
            mode: self.mode,
            resource: self.resource,
            object: self.object,
            index: self.index,
            native: self.native.map(|native| Box::new(bind(*native))),
        }
    }
}

/// The locks that waiting sessions asked for, and what the server spent on listing them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListedLocks<Native> {
    pub waits: Vec<LockWait<Native>>,
    pub cost: ReadCost,
}

impl<Native> ListedLocks<Native> {
    /// From a server that doesn't say what the list cost it.
    pub fn without_cost(waits: Vec<LockWait<Native>>) -> Self {
        Self { waits, cost: ReadCost::default() }
    }

    pub fn map_native<Bound>(self, bind: impl Fn(Native) -> Bound) -> ListedLocks<Bound> {
        ListedLocks { waits: self.waits.into_iter().map(|wait| wait.map_native(&bind)).collect(), cost: self.cost }
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct NativeBlockingOwnerContext {
    pub owner: ActivityWaitOwner,
    pub actor: Option<ActivityKey>,
    pub statement: Option<NativeIdentity>,
    pub native_wait: Option<String>,
    pub wait_ms: Option<Counter>,
    /// All native current requests of this exact session generation, across databases. None stays unknown.
    pub current_requests: Option<Counter>,
    pub complete_request_population: bool,
}
impl NativeBlockingOwnerContext {
    pub fn is_valid(&self) -> bool {
        self.owner.is_valid()
            && self
                .actor
                .as_ref()
                .is_none_or(|actor| actor.is_valid() && self.owner.session().as_ref() == Some(&actor.session))
            && self.statement.as_ref().is_none_or(|statement| {
                statement.is_valid() && self.actor.as_ref().is_some_and(|actor| actor.request.is_some())
            })
            && self.native_wait.as_deref().is_none_or(|native| {
                !native.is_empty()
                    && native.len() <= 256
                    && !native.chars().any(char::is_control)
                    && self.actor.is_some()
            })
            && (self.wait_ms.is_none() || self.native_wait.is_some())
            && (!self.complete_request_population || self.current_requests.is_some())
            && self.current_requests.is_none_or(|count| match count.get() {
                0 => self.actor.as_ref().is_none_or(|actor| actor.request.is_none()) && self.statement.is_none(),
                1 => true,
                _ => {
                    self.actor.is_none()
                        && self.statement.is_none()
                        && self.native_wait.is_none()
                        && self.wait_ms.is_none()
                }
            })
    }
    pub fn matches_row<Row: ActivityFrameEntry>(&self, row: &Row, index: &super::ActivityIndex<'_, Row>) -> bool {
        if !self.is_valid() || self.statement.is_none() {
            return false;
        }
        let Some(indexed) = index.by_key().get(row.activity_key()).copied() else {
            return false;
        };
        std::ptr::eq(indexed, row)
            && self.actor.as_ref() == Some(indexed.activity_key())
            && self.statement.as_ref() == indexed.current_statement_identity()
            && index.has_session_generation_authority(&indexed.activity_key().session)
    }
    pub fn has_single_current_request(&self) -> bool {
        self.complete_request_population
            && self.current_requests == Some(Counter::new(1))
            && self.actor.as_ref().is_some_and(|actor| actor.request.is_some())
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::NativeActivityIdentity;
    #[test]
    fn binding_a_lock_wait_preserves_all_labels_and_only_converts_observed_native_detail() {
        let wait = LockWait {
            session: "42".to_owned(),
            mode: Some("S".to_owned()),
            resource: Some("OBJECT".to_owned()),
            object: None,
            index: Some("ix".to_owned()),
            native: Some(Box::new(0_u32)),
        };
        let bound = wait.map_native(|id| id.to_string());
        assert_eq!(bound.session, "42");
        assert_eq!(bound.mode.as_deref(), Some("S"));
        assert_eq!(bound.resource.as_deref(), Some("OBJECT"));
        assert!(bound.object.is_none());
        assert_eq!(bound.index.as_deref(), Some("ix"));
        assert_eq!(bound.native.as_deref().map(String::as_str), Some("0"));
        let missing: LockWait<String> = LockWait::<u32>::default().map_native(|_| unreachable!());
        assert!(missing.native.is_none());
    }

    fn point() -> NativeBlockingOwnerContext {
        let session = NativeActivityIdentity { id: "55".into(), generation: "native-login".into() };
        NativeBlockingOwnerContext {
            owner: ActivityWaitOwner::Session { id: session.id.clone(), generation: Some(session.generation.clone()) },
            actor: Some(ActivityKey {
                session,
                request: Some(NativeActivityIdentity { id: "0".into(), generation: "native-request".into() }),
                transaction: None,
            }),
            statement: Some(NativeIdentity::new("observed-statement")),
            native_wait: Some("ASYNC_NETWORK_IO".into()),
            wait_ms: Some(Counter::new(37)),
            current_requests: Some(Counter::new(1)),
            complete_request_population: true,
        }
    }
    #[test]
    fn single_request_requires_positive_complete_native_population_and_preserves_unknown_or_multiple() {
        let original = point();
        assert!(original.is_valid() && original.has_single_current_request());
        let mut unknown = original.clone();
        unknown.current_requests = None;
        unknown.complete_request_population = false;
        assert!(unknown.is_valid());
        assert!(!unknown.has_single_current_request());
        let mut multiple = original.clone();
        multiple.current_requests = Some(Counter::new(2));
        assert!(!multiple.is_valid(), "no selected request may represent a multiple-request owner");
        multiple.actor = None;
        multiple.statement = None;
        multiple.native_wait = None;
        multiple.wait_ms = None;
        assert!(multiple.is_valid());
        assert!(!multiple.has_single_current_request());
        let mut mismatch = original;
        mismatch.owner = ActivityWaitOwner::Session { id: "56".into(), generation: Some("native-login".into()) };
        assert!(!mismatch.is_valid());
    }

    #[derive(Clone)]
    struct StubRow {
        key: ActivityKey,
        statement: Option<NativeIdentity>,
        unscoped_authority: bool,
    }

    impl ActivityFrameEntry for StubRow {
        fn blocking_owners(&self) -> &[ActivityWaitOwner] {
            &[]
        }
        fn activity_key(&self) -> &ActivityKey {
            &self.key
        }
        fn current_statement_identity(&self) -> Option<&NativeIdentity> {
            self.statement.as_ref()
        }
        fn entry_is_valid(&self) -> bool {
            true
        }
        fn is_kind(&self, _: crate::activity::SessionKind) -> bool {
            false
        }
    }

    impl super::super::ActivityFrameParticipant for StubRow {
        fn has_session_generation_authority(&self) -> bool {
            self.unscoped_authority
        }
    }

    #[test]
    fn matches_row_honors_frame_index_session_generation_authority() {
        let context = point();
        let denied = StubRow {
            key: context.actor.clone().unwrap(),
            statement: context.statement.clone(),
            unscoped_authority: false,
        };
        let denied_index = super::super::ActivityIndex::new([&denied]).unwrap();
        assert!(!context.matches_row(&denied, &denied_index));

        let established = StubRow {
            key: context.actor.clone().unwrap(),
            statement: context.statement.clone(),
            unscoped_authority: true,
        };
        let established_index = super::super::ActivityIndex::new([&established]).unwrap();
        assert!(context.matches_row(&established, &established_index));

        let mut disqualified_peer = denied.clone();
        disqualified_peer.key.request.as_mut().unwrap().id = "1".into();
        let disqualified_index = super::super::ActivityIndex::new([&established, &disqualified_peer]).unwrap();
        assert!(!context.matches_row(&established, &disqualified_index));

        let empty_index = super::super::ActivityIndex::<StubRow>::new(std::iter::empty()).unwrap();
        assert!(!context.matches_row(&established, &empty_index));
    }

    #[test]
    fn matches_row_refuses_cloned_forged_and_mutated_rows_not_in_index() {
        let context = point();
        let established = StubRow {
            key: context.actor.clone().unwrap(),
            statement: context.statement.clone(),
            unscoped_authority: true,
        };
        let index = super::super::ActivityIndex::new([&established]).unwrap();
        assert!(context.matches_row(&established, &index));

        // Cloned row has identical fields and an authorized session key, but is not the indexed row.
        let cloned = established.clone();
        assert!(!context.matches_row(&cloned, &index));

        // Forged row borrowing an authorized session key with an unindexed request id.
        let mut forged_key = context.clone();
        forged_key.actor.as_mut().unwrap().request.as_mut().unwrap().id = "99".into();
        let forged_row = StubRow {
            key: forged_key.actor.clone().unwrap(),
            statement: forged_key.statement.clone(),
            unscoped_authority: true,
        };
        assert!(!forged_key.matches_row(&forged_row, &index));

        // Indexed row has a different statement; a forged clone bearing context.statement must not match.
        let different_stmt = StubRow {
            key: context.actor.clone().unwrap(),
            statement: Some(NativeIdentity::new("other-statement")),
            unscoped_authority: true,
        };
        let different_index = super::super::ActivityIndex::new([&different_stmt]).unwrap();
        assert!(!context.matches_row(&established, &different_index));
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum NativeRelationLockEdge {
    GrantedConflict,
    PendingOnlyConflict,
    GrantedAndPendingConflict,
    Unknown,
}
