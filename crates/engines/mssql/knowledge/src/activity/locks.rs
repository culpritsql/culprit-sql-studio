//! SQL Server reports a blocking SESSION, not its acquiring request or exact locked object/mode.
use culprit_model::{
    ActivityKey, ObservationBounds,
    i18n::{Message, MessageValue},
    message,
    time::canonical_time,
};
use culprit_protocol::{MAX_BLOCKING_LOOKUPS, activity::NativeBlockingOwnerContext};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use ts_rs::TS;

pub mod list;
mod object;
pub use object::{
    MssqlLockTransaction, MssqlObjectLockAvailability, MssqlObjectLockBlocker, MssqlObjectLockMode,
    MssqlObjectLockPoint, MssqlObjectLockResource, MssqlObjectLockWaitEdge,
};

/// A matching object data-lock request allows investigating escalation. It cannot
/// identify the acquiring statement or establish that escalation actually occurred.
pub fn focused_lock_guidance<Native>(
    head: &ActivityKey,
    wait_type: &str,
    lock: &culprit_protocol::activity::LockWait<Native>,
    object_point: impl FnOnce(&Native) -> Option<&MssqlObjectLockPoint>,
) -> Option<(Message, Message)> {
    let mode = lock.mode.as_deref()?;
    if !lock.resource.as_deref()?.eq_ignore_ascii_case("OBJECT")
        || wait_type.strip_prefix("LCK_M_") != Some(mode)
        || !matches!(MssqlObjectLockMode::from_native(mode), MssqlObjectLockMode::Other(_))
    {
        return None;
    }
    // A native point can retain an earlier mode and label even when the settling read
    // lost visibility. These display fields cannot override incomplete native evidence.
    if let Some(native) = lock.native.as_deref()
        && !object_point(native)?.granted_data_conflict(head)
    {
        return None;
    }
    let object = lock.object.as_deref().unwrap_or_default();
    Some((
        message!(
            "view.blocking.synthesis.object_escalation.mechanism",
            head = head.session.id.as_str(),
            has_object = MessageValue::keyword(if object.is_empty() { "no" } else { "yes" }),
            object = object
        ),
        message!("view.blocking.synthesis.object_escalation.action"),
    ))
}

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
    pub fn output_for<Relation>(
        &self,
        owner: &culprit_protocol::ActivityWaitOwner,
    ) -> Option<culprit_protocol::blocking::output::OutputPoint<'_, Relation>> {
        use culprit_protocol::blocking::output::{OutputBlockingDependency, OutputPoint};
        let context = self.owners.iter().find(|context| &context.owner == owner)?;
        Some(OutputPoint {
            observed_at: &self.observed_at,
            owner: context,
            kind: OutputBlockingDependency::NativeSession,
        })
    }

    pub fn matches_lock<Native>(&self, key: &ActivityKey, lock: &culprit_protocol::activity::LockWait<Native>) -> bool {
        self.is_valid_for(key)
            && lock.resource.is_none()
            && lock.mode.is_none()
            && lock.object.is_none()
            && lock.index.is_none()
    }
}

/// Bounded lock details observed on a SQL Server participant's original frame.
/// Only the host's lock is saved. Tests save this one, because a page investigation is named by its saved request.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "native-test-support"), derive(Serialize, Deserialize))]
pub enum MssqlActivityLock {
    BlockingSession(Box<MssqlBlockingSessionPoint>),
    Object(Box<MssqlObjectLockPoint>),
}

impl MssqlObjectLockPoint {
    fn granted_data_conflict(&self, head: &ActivityKey) -> bool {
        let Some(requested) = &self.requested_mode else { return false };
        self.blockers.iter().any(|owner| {
            owner.context.actor.as_ref() == Some(head)
                && self.edge(owner) == culprit_protocol::activity::NativeRelationLockEdge::GrantedConflict
                && owner.granted_modes.iter().any(|granted| {
                    matches!(granted, MssqlObjectLockMode::Other(_)) && requested.conflicts_with(granted) == Some(true)
                })
        })
    }

    pub fn matches_lock<Native>(&self, key: &ActivityKey, lock: &culprit_protocol::activity::LockWait<Native>) -> bool {
        self.is_valid_for(key)
            && self.resource.as_ref().is_none_or(|_| lock.resource.as_deref() == Some("OBJECT"))
            && self.requested_mode.as_ref().is_none_or(|mode| lock.mode.as_deref() == Some(mode.native()))
    }
}

impl culprit_protocol::activity::ActivityLock for MssqlActivityLock {
    fn is_valid_for_lock(&self, key: &ActivityKey, lock: &culprit_protocol::activity::LockWait<Self>) -> bool {
        match self {
            Self::BlockingSession(point) => point.matches_lock(key, lock),
            Self::Object(point) => point.matches_lock(key, lock),
        }
    }
}
