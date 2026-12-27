//! Requests that queue behind another request's pending lock.
use crate::activity::{ActivityLock, ActivityWaitOwner, NativeRelationLockEdge};
use culprit_model::{
    ActivityKey,
    blocking::{MetadataQueueAffected, MetadataQueueHolder, MetadataQueueIssue, MetadataQueueStatus},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MetadataQueueCascade<Resource> {
    pub key: String,
    pub observed_at: String,
    pub resource: Resource,
    /// Native name captured with this point; never a historical/current schema or action authority.
    pub object_label: Option<String>,
    pub gatekeeper: ActivityKey,
    pub requested_mode: String,
    pub holders: Vec<MetadataQueueHolder>,
    pub affected: Vec<MetadataQueueAffected>,
}
impl<Resource> MetadataQueueCascade<Resource> {
    fn map_resource<Host>(self, host: impl Fn(Resource) -> Host) -> MetadataQueueCascade<Host> {
        let Self { key, observed_at, resource, object_label, gatekeeper, requested_mode, holders, affected } = self;
        let resource = host(resource);
        MetadataQueueCascade { key, observed_at, resource, object_label, gatekeeper, requested_mode, holders, affected }
    }
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MetadataQueueEvidence<Resource> {
    pub status: MetadataQueueStatus,
    /// Who may stand in the queue, from an engine that lists its locks and doesn't say who waits for whom.
    pub candidates: Vec<Resource>,
    pub cascades: Vec<MetadataQueueCascade<Resource>>,
    pub issues: Vec<MetadataQueueIssue>,
}

impl<Resource> MetadataQueueEvidence<Resource> {
    /// The same evidence, with its resources in the form that the host keeps for all engines.
    pub fn map_resource<Host>(self, host: impl Fn(Resource) -> Host) -> MetadataQueueEvidence<Host> {
        MetadataQueueEvidence {
            status: self.status,
            candidates: self.candidates.into_iter().map(&host).collect(),
            cascades: self.cascades.into_iter().map(|case| case.map_resource(&host)).collect(),
            issues: self.issues,
        }
    }

    pub fn affecting<'a>(
        &'a self,
        waiter: &'a ActivityKey,
    ) -> impl Iterator<Item = &'a MetadataQueueCascade<Resource>> {
        self.cascades.iter().filter(move |case| case.affected.iter().any(|affected| &affected.actor == waiter))
    }
}

/// A native point plus its coverage verdicts. The display label is attached by the authenticated lock.
pub struct QueuePoint<Resource> {
    pub observed_at: String,
    pub object_label: Option<String>,
    pub settled_at: Option<String>,
    pub participant_matches: bool,
    pub unavailable_issue: Option<MetadataQueueIssue>,
    pub resource: Option<Resource>,
    pub requested_mode: Option<String>,
    pub snapshot_rows: u32,
    pub snapshot_limit: u32,
    pub snapshot_complete: bool,
    pub blockers_complete: bool,
    pub blockers: Vec<QueueEdge>,
}
impl<Resource> QueuePoint<Resource> {
    /// The same point, with its resource in the form that the host keeps for all engines.
    pub fn map_resource<Host>(self, host: impl FnOnce(Resource) -> Host) -> QueuePoint<Host> {
        let Self {
            observed_at,
            object_label,
            settled_at,
            participant_matches,
            unavailable_issue,
            resource,
            requested_mode,
            snapshot_rows,
            snapshot_limit,
            snapshot_complete,
            blockers_complete,
            blockers,
        } = self;
        QueuePoint {
            observed_at,
            object_label,
            settled_at,
            participant_matches,
            unavailable_issue,
            resource: resource.map(host),
            requested_mode,
            snapshot_rows,
            snapshot_limit,
            snapshot_complete,
            blockers_complete,
            blockers,
        }
    }
}
/// Each edge reports the native owner and the modes the engine judged to conflict.
pub struct QueueEdge {
    pub actor: Option<ActivityKey>,
    pub native_owner: ActivityWaitOwner,
    pub waiting_mode: Option<String>,
    pub conflicting_granted_modes: Vec<String>,
    pub relation: NativeRelationLockEdge,
}

/// The engine supplies eligibility and exact native mode conflicts for its lock format.
pub trait QueueLock: ActivityLock {
    /// What the lock protects, or whatever else the engine can say about the queue in front of it.
    type Resource: Clone + Eq + Serialize;
    /// The lock's place in a queue. `None` if the engine records no queue for it.
    fn queue_point(&self) -> Option<QueuePoint<Self::Resource>>;
}
