//! SQL Server reports a blocking SESSION, not its acquiring request or exact locked object/mode.
use super::{
    ActivityKey, BTreeSet, CollectionDescription, Deserialize, MAX_BLOCKING_LOOKUPS, ObservationBounds, Serialize, TS,
    canonical_time,
};
use crate::blocking::NativeBlockingOwnerContext;

mod object;
pub use object::{
    MssqlLockTransaction, MssqlObjectLockAvailability, MssqlObjectLockBlocker, MssqlObjectLockMode,
    MssqlObjectLockPoint, MssqlObjectLockResource, MssqlObjectLockWaitEdge,
};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(crate::EngineOwners)]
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
    pub fn accepts_source(&self, source: &CollectionDescription) -> bool {
        source.target.engine() == crate::engine_ids::MSSQL
            && source.observation.focused_blocking_result().is_some()
            && source.observation.activity().is_some_and(|snapshot| {
                ObservationBounds::new(&snapshot.observed_from, &snapshot.observed_until)
                    .is_some_and(|bounds| bounds.contains(&self.observed_at))
            })
    }
}
