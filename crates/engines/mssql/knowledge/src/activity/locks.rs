//! SQL Server reports a blocking SESSION, not its acquiring request or exact locked object/mode.
use culprit_model::{ActivityKey, ObservationBounds, time::canonical_time};
use culprit_protocol::{MAX_BLOCKING_LOOKUPS, activity::NativeBlockingOwnerContext};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

mod object;
pub use object::{
    MssqlLockTransaction, MssqlObjectLockAvailability, MssqlObjectLockBlocker, MssqlObjectLockMode,
    MssqlObjectLockPoint, MssqlObjectLockResource, MssqlObjectLockWaitEdge,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId)]
pub struct MssqlBlockingSessionPoint {
    pub observed_at: String,
    pub waiter: ActivityKey,
    pub owners: Vec<NativeBlockingOwnerContext>,
}
impl MssqlBlockingSessionPoint {
    pub fn is_valid_for(&self, key: &ActivityKey) -> bool {
        &self.waiter == key
            && key.is_valid()
            && key.request.is_some()
            && canonical_time(&self.observed_at).is_ok()
            && self.owners.len() <= MAX_BLOCKING_LOOKUPS as usize
            && self.owners.iter().all(NativeBlockingOwnerContext::is_valid)
            && self.owners.iter().map(|context| &context.owner).collect::<BTreeSet<_>>().len() == self.owners.len()
    }
    pub fn observed_within(&self, bounds: &ObservationBounds) -> bool {
        bounds.contains(&self.observed_at)
    }
}

impl MssqlBlockingSessionPoint {
    pub fn matches_lock<Native>(&self, key: &ActivityKey, lock: &culprit_protocol::activity::LockWait<Native>) -> bool {
        self.is_valid_for(key)
            && lock.resource.is_none()
            && lock.mode.is_none()
            && lock.object.is_none()
            && lock.index.is_none()
    }
}

impl culprit_protocol::activity::ActivityLock for MssqlBlockingSessionPoint {
    fn is_valid_for_lock(&self, key: &ActivityKey, lock: &culprit_protocol::activity::LockWait<Self>) -> bool {
        self.matches_lock(key, lock)
    }
}
