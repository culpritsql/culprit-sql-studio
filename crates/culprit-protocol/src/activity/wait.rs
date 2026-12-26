//! A participant's wait and original native lock measurements in the same frame.
use super::{ActivityWaitClass, ActivityWaitOwner, LockWait, MAX_ACTIVITY_LOCK_RESOURCES};
use culprit_model::{ActivityKey, Counter, identity::valid_activity_label, wait_resources::ObservedWaitResource};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

const MAX_WAIT_OWNERS: usize = 64;
const MAX_LOCK_OBJECT_BYTES: usize = 2048;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct ActivityWait<Native> {
    pub class: Option<ActivityWaitClass>,
    /// Identified wait targets only. An empty list does not establish absence of resource contention.
    pub identified_resources: Vec<ObservedWaitResource>,
    pub native_type: Option<String>,
    pub elapsed_ms: Option<Counter>,
    pub owners: Vec<ActivityWaitOwner>,
    /// None is uncollected lock detail, distinct from an observed empty set.
    pub resources: Option<Vec<LockWait<Native>>>,
}

/// What an engine recorded about a lock that a request waits for.
pub trait ActivityLock: Sized {
    /// Whether it can stand beside this wait of this request. The host keeps the evidence of all engines in one type, so
    /// nobody looks at the evidence that the wait itself holds.
    fn is_valid_for_lock<Native>(&self, key: &ActivityKey, lock: &LockWait<Native>) -> bool;
}

impl ActivityLock for std::convert::Infallible {
    fn is_valid_for_lock<Native>(&self, _: &ActivityKey, _: &LockWait<Native>) -> bool {
        match *self {}
    }
}

impl<Native: ActivityLock> ActivityWait<Native> {
    pub fn is_valid_for(&self, key: &ActivityKey) -> bool {
        self.native_type.as_deref().is_none_or(valid_activity_label)
            && self.identified_resources.len() <= culprit_model::wait_resources::MAX_IDENTIFIED_WAIT_RESOURCES
            && self.identified_resources.iter().all(ObservedWaitResource::is_valid)
            && self.identified_resources.iter().collect::<std::collections::HashSet<_>>().len()
                == self.identified_resources.len()
            && self.owners.len() <= MAX_WAIT_OWNERS
            && self.owners.iter().all(ActivityWaitOwner::is_valid)
            && self.resources.as_ref().is_none_or(|resources| {
                resources.len() <= MAX_ACTIVITY_LOCK_RESOURCES
                    && resources.iter().all(|resource| {
                        resource.session == key.session.id
                            && resource.native.as_deref().is_none_or(|native| native.is_valid_for_lock(key, resource))
                            && [&resource.mode, &resource.resource]
                                .into_iter()
                                .flatten()
                                .all(|value| valid_activity_label(value))
                            && [&resource.object, &resource.index]
                                .into_iter()
                                .flatten()
                                .all(|value| value.len() <= MAX_LOCK_OBJECT_BYTES)
                    })
            })
    }
}

impl<Native> ActivityWait<Native> {
    /// For everybody who may not see values. Rows that differ only in the hash of a value are then one.
    pub fn hide_values_of_locks(&mut self) {
        self.identified_resources.iter_mut().for_each(ObservedWaitResource::hide_value);
        let mut named = std::collections::HashSet::new();
        self.identified_resources.retain(|resource| named.insert(resource.clone()));
    }

    pub fn map_native<Bound>(self, mut bind: impl FnMut(Native) -> Bound) -> ActivityWait<Bound> {
        ActivityWait {
            class: self.class,
            identified_resources: self.identified_resources,
            native_type: self.native_type,
            elapsed_ms: self.elapsed_ms,
            owners: self.owners,
            resources: self.resources.map(|locks| locks.into_iter().map(|lock| lock.map_native(&mut bind)).collect()),
        }
    }
}
