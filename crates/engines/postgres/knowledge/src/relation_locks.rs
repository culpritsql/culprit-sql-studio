//! PostgreSQL relation lock tags, modes, and point-in-time blocker snapshots.
use crate::secondary_recovery::{PostgresRelationLockMode, PostgresRelationLockTag};
use culprit_model::{ActivityKey, time::canonical_time};
use culprit_protocol::{
    MAX_BLOCKING_LOOKUPS, MAX_BLOCKING_PARTICIPANTS, MAX_FOCUSED_LOCK_SNAPSHOT_ROWS, MAX_NATIVE_RELATION_LOCK_MODES,
    activity::{ActivityWaitOwner, NativeBlockingOwnerContext, NativeRelationLockEdge, TransactionWaitOwner},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresLockBlocker {
    /// The original pg_blocking_pids result. Zero is an unresolved prepared-transaction owner.
    pub native_pid: String,
    /// Same-resource actor metadata guarded against the already reached original participant generation.
    pub actor: Option<ActivityKey>,
    /// Native activity/worker roster established a single backend, not a normalized parallel group leader.
    pub single_backend: bool,
    pub granted_modes: Vec<PostgresRelationLockMode>,
    pub waiting_mode: Option<PostgresRelationLockMode>,
    /// The same matched-actor query's wait, independently of the earlier Activity wait.
    #[serde(deserialize_with = "Option::deserialize")]
    pub output_context: Option<NativeBlockingOwnerContext>,
}
impl PostgresLockBlocker {
    fn is_valid(&self) -> bool {
        family_knowledge::maintenance_progress::oid(&self.native_pid)
            && self.actor.as_ref().is_none_or(|actor| {
                postgres_actor(actor) && actor.session.id == self.native_pid && self.native_pid != "0"
            })
            && (!self.single_backend || self.actor.is_some())
            && self.granted_modes.len() <= MAX_NATIVE_RELATION_LOCK_MODES
            && self.granted_modes.iter().all(PostgresRelationLockMode::is_valid)
            && self.granted_modes.iter().collect::<BTreeSet<_>>().len() == self.granted_modes.len()
            && self.waiting_mode.as_ref().is_none_or(PostgresRelationLockMode::is_valid)
            && self.output_context.as_ref().is_none_or(|context| {
                context.is_valid() && context.owner == self.owner() && context.actor == self.actor
            })
    }
    pub fn owner(&self) -> ActivityWaitOwner {
        if self.native_pid == "0" {
            ActivityWaitOwner::Transaction { native_id: "0".into(), owner: TransactionWaitOwner::Prepared }
        } else {
            ActivityWaitOwner::Session {
                id: self.native_pid.clone(),
                generation: self.actor.as_ref().map(|actor| actor.session.generation.clone()),
            }
        }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PostgresLockPoint {
    pub observed_at: String,
    /// Expected original selector; waiter_matches separately records the native generation guard.
    pub waiter: ActivityKey,
    pub waiter_matches: bool,
    pub single_backend: bool,
    /// Retained relevant backend/parallel-worker rows, bounded separately from the lock snapshot.
    pub actor_rows: u32,
    pub resource: Option<PostgresRelationLockTag>,
    pub requested_mode: Option<PostgresRelationLockMode>,
    /// A bounded prefix is never a complete resource/mode census, even when the owning Activity frame reached EOF.
    pub snapshot_rows: u32,
    pub snapshot_limit: u32,
    pub snapshot_complete: bool,
    pub blockers_complete: bool,
    pub blockers: Vec<PostgresLockBlocker>,
}
impl PostgresLockPoint {
    pub fn is_valid_for(&self, key: &ActivityKey) -> bool {
        &self.waiter == key
            && postgres_actor(key)
            && key.request.is_some()
            && (!self.single_backend || self.waiter_matches && self.actor_rows <= MAX_BLOCKING_PARTICIPANTS)
            && self.actor_rows <= MAX_BLOCKING_PARTICIPANTS + 1
            && (!self.waiter_matches || self.actor_rows > 0)
            && self.blockers.iter().all(|owner| !owner.single_backend || self.actor_rows <= MAX_BLOCKING_PARTICIPANTS)
            && canonical_time(&self.observed_at).is_ok()
            && self.resource.as_ref().is_none_or(PostgresRelationLockTag::is_valid)
            && self.requested_mode.as_ref().is_none_or(PostgresRelationLockMode::is_valid)
            && (self.resource.is_some() == self.requested_mode.is_some())
            && self.snapshot_limit == MAX_FOCUSED_LOCK_SNAPSHOT_ROWS
            && self.snapshot_rows <= self.snapshot_limit + 1
            && (self.snapshot_complete == (self.snapshot_rows <= self.snapshot_limit))
            && self.blockers.len() <= MAX_BLOCKING_LOOKUPS as usize
            && self.blockers.iter().all(PostgresLockBlocker::is_valid)
            && self.blockers.iter().map(|owner| &owner.native_pid).collect::<BTreeSet<_>>().len() == self.blockers.len()
    }
    pub fn matches_lock_resource(&self, key: &ActivityKey, resource: Option<&str>, mode: Option<&str>) -> bool {
        self.is_valid_for(key)
            && self
                .requested_mode
                .as_ref()
                .is_none_or(|requested| resource == Some("relation") && mode == Some(requested.native()))
    }

    pub fn edge(&self, owner: &PostgresLockBlocker) -> NativeRelationLockEdge {
        if !self.waiter_matches
            || !self.single_backend
            || self.actor_rows > MAX_BLOCKING_PARTICIPANTS
            || !owner.single_backend
            || !self.snapshot_complete
            || !self.blockers_complete
            || self.resource.is_none()
            || owner.actor.is_none()
        {
            return NativeRelationLockEdge::Unknown;
        }
        let Some(requested) = &self.requested_mode else { return NativeRelationLockEdge::Unknown };
        let Some(granted) =
            owner.granted_modes.iter().map(|mode| requested.conflicts_with(mode)).collect::<Option<Vec<_>>>()
        else {
            return NativeRelationLockEdge::Unknown;
        };
        let Some(pending) =
            owner.waiting_mode.as_ref().map(|mode| requested.conflicts_with(mode)).unwrap_or(Some(false))
        else {
            return NativeRelationLockEdge::Unknown;
        };
        match (granted.into_iter().any(|conflict| conflict), pending) {
            (true, false) => NativeRelationLockEdge::GrantedConflict,
            (false, true) => NativeRelationLockEdge::PendingOnlyConflict,
            (true, true) => NativeRelationLockEdge::GrantedAndPendingConflict,
            (false, false) => NativeRelationLockEdge::Unknown,
        }
    }
}
fn postgres_actor(key: &ActivityKey) -> bool {
    let pid = key.session.id.parse::<i32>().ok();
    key.is_valid()
        && pid.is_some_and(|pid| pid > 0 && pid.to_string() == key.session.id)
        && canonical_time(&key.session.generation).is_ok()
        && key
            .request
            .as_ref()
            .is_none_or(|request| request.id == "statement" && canonical_time(&request.generation).is_ok())
        && key.transaction.as_deref().is_none_or(|at| canonical_time(at).is_ok())
}

#[cfg(test)]
mod tests;

impl culprit_protocol::activity::ActivityLock for PostgresLockPoint {
    fn is_valid_for_lock(&self, key: &ActivityKey, lock: &culprit_protocol::activity::LockWait<Self>) -> bool {
        self.matches_lock_resource(key, lock.resource.as_deref(), lock.mode.as_deref())
    }
}

#[cfg(test)]
mod blocking_wording_tests {
    use culprit_protocol::activity::LockWait;
    use culprit_protocol::blocking::{lock_kind_in, lock_phrase_in};

    #[test]
    fn postgres_lock_names_and_row_locks_read_as_words() {
        let profile = &culprit_postgres_portable::PROFILE;
        let ddl: LockWait<()> = LockWait {
            session: "1".into(),
            mode: Some("AccessExclusiveLock".into()),
            resource: Some("relation".into()),
            object: Some("public.orders".into()),
            index: None,
            native: None,
        };
        assert_eq!(lock_phrase_in(profile, None, Some(&ddl)).unwrap(), "a table-wide exclusive lock on public.orders");
        let row: LockWait<()> = LockWait {
            session: "9".into(),
            mode: Some("ShareLock".into()),
            resource: Some("transactionid".into()),
            object: Some("public.orders".into()),
            index: None,
            native: None,
        };
        assert_eq!(
            lock_phrase_in(profile, Some("Lock: transactionid"), Some(&row)).unwrap(),
            "a row lock on public.orders"
        );
        let tuple = LockWait { resource: Some("tuple".into()), ..row.clone() };
        assert_eq!(lock_kind_in(profile, None, Some(&tuple)).unwrap(), "a row lock");
        let row_excl =
            LockWait { mode: Some("RowExclusiveLock".into()), resource: Some("relation".into()), ..ddl.clone() };
        assert_eq!(lock_kind_in(profile, None, Some(&row_excl)).unwrap(), "a RowExclusiveLock");
        let siread = LockWait { mode: Some("SIREAD".into()), resource: Some("relation".into()), ..ddl };
        assert_eq!(lock_kind_in(profile, None, Some(&siread)).unwrap(), "a SIREAD lock");
    }
}
