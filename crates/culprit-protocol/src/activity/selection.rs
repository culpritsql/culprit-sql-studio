//! Select active requests and the blockers they reach in one authenticated frame.
use super::{
    ActivityBlockingStatus, ActivityCondition, ActivityFrameEntry, ActivityIndex, ActivityWaitOwner,
    BlockingObservation, all_observed,
};
use crate::collector_fleet::ActivityPolicy;
use culprit_model::{ActivityKey, ActivityScopeBasis, Counter, Result};
use std::collections::{BTreeMap, BTreeSet};

/// Measured activity and source visibility. Generation authority belongs to
/// the caller's index, independently of these counters and waiting flags.
pub struct ActivityTiming {
    pub scope: ActivityScopeBasis,
    pub blocking_status: ActivityBlockingStatus,
    pub idle: bool,
    pub open_transactions: Option<u32>,
    pub elapsed_ms: Option<Counter>,
    pub waiting_on_lock: Option<bool>,
    pub wait_elapsed_ms: Option<Counter>,
    /// It works on the storage itself, such as a backup or an index build.
    pub is_maintenance: bool,
    /// What earlier runs say about how long it may take. `None` if nobody knows one.
    pub known_limit_ms: Option<u32>,
}

impl ActivityTiming {
    fn scope_allows_diagnosis(&self, instance_member: bool) -> bool {
        match self.scope {
            ActivityScopeBasis::OtherDatabase | ActivityScopeBasis::BlockingReference => false,
            ActivityScopeBasis::InstanceMember => instance_member,
            _ => true,
        }
    }

    pub fn blocking_uncertain(&self, key: &ActivityKey, policy: &ActivityPolicy, instance_member: bool) -> bool {
        self.blocking_status == ActivityBlockingStatus::Unknown
            && self.scope_allows_diagnosis(instance_member)
            && key.request.is_some()
            && reached(self.elapsed_ms, policy.blocked_after_ms)
    }

    pub fn conditions(
        &self,
        row: &impl ActivityFrameEntry,
        policy: &ActivityPolicy,
        instance_member: bool,
        session_authority: bool,
    ) -> Vec<ActivityCondition> {
        if !session_authority || !self.scope_allows_diagnosis(instance_member) || row.activity_key().request.is_none() {
            return Vec::new();
        }
        let mut conditions = Vec::new();
        if policy
            .running_limit_ms(self.is_maintenance, self.known_limit_ms)
            .is_some_and(|limit| reached(self.elapsed_ms, limit))
        {
            conditions.push(ActivityCondition::LongRunning);
        }
        if reached(self.wait_elapsed_ms, policy.blocked_after_ms)
            && (self.waiting_on_lock == Some(true) || row.blocking_owners().iter().any(ActivityWaitOwner::is_blocker))
        {
            conditions.push(ActivityCondition::Blocked);
        }
        conditions
    }

    fn idle_blocker(&self, key: &ActivityKey, instance_member: bool) -> bool {
        self.scope_allows_diagnosis(instance_member)
            && self.idle
            && key.request.is_none()
            && key.transaction.is_some()
            && self.open_transactions.is_some_and(|count| count > 0)
    }
}

fn reached(elapsed: Option<Counter>, threshold: u32) -> bool {
    elapsed.is_some_and(|value| value.get() >= u64::from(threshold))
}

pub struct ActivitySelection {
    pub keys: BTreeSet<ActivityKey>,
    pub blocking: Vec<BlockingObservation>,
    pub conditions: BTreeMap<ActivityKey, Vec<ActivityCondition>>,
    pub uncertain: BTreeSet<ActivityKey>,
}

impl<'a, Row: ActivityFrameEntry> ActivityIndex<'a, Row> {
    /// Select diagnosed rows and uncertain roots before following visible owner
    /// links. A disqualified session can carry uncertainty but no positive condition.
    pub fn select_activity(
        &self,
        policy: &ActivityPolicy,
        instance_member: bool,
        timing: impl Fn(&'a Row) -> ActivityTiming,
    ) -> Result<ActivitySelection> {
        policy.validate()?;
        let mut conditions = BTreeMap::new();
        let mut uncertain = BTreeSet::new();
        let mut blocked_roots = Vec::new();
        for (key, &row) in self.by_key() {
            let time = timing(row);
            if time.blocking_uncertain(key, policy, instance_member) {
                uncertain.insert(key.clone());
            }
            let observed =
                time.conditions(row, policy, instance_member, self.has_session_generation_authority(&key.session));
            if observed.contains(&ActivityCondition::Blocked) {
                blocked_roots.push(key.clone());
            }
            if !observed.is_empty() {
                conditions.insert(key.clone(), observed);
            }
        }
        for key in all_observed(&blocked_roots, self) {
            if self.has_session_generation_authority(&key.session)
                && timing(self.by_key()[&key]).idle_blocker(&key, instance_member)
            {
                conditions.entry(key).or_default().push(ActivityCondition::IdleBlocker);
            }
        }
        let roots = conditions.keys().chain(uncertain.iter()).cloned().collect::<Vec<_>>();
        let keys = all_observed(&roots, self);
        let blocking = self.blocking_for(keys.iter());
        Ok(ActivitySelection { keys, blocking, conditions, uncertain })
    }

    pub fn blocking_observations(&self) -> Vec<BlockingObservation> {
        self.blocking_for(self.by_key().keys())
    }

    fn blocking_for<'k>(&self, keys: impl Iterator<Item = &'k ActivityKey>) -> Vec<BlockingObservation> {
        let mut edges = BTreeSet::new();
        for key in keys {
            if key.request.is_none() || !self.has_session_generation_authority(&key.session) {
                continue;
            }
            for owner in self.by_key()[key].blocking_owners().iter().filter(|owner| owner.is_blocker()) {
                let owner_observed =
                    owner.session().is_some_and(|session| self.has_session_generation_authority(&session));
                edges.insert(BlockingObservation { waiter: key.clone(), owner: owner.clone(), owner_observed });
            }
        }
        edges.into_iter().collect()
    }
}
