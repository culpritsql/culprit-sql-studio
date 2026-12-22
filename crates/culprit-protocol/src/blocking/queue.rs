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
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MetadataQueueEvidence<Resource, Candidate> {
    pub status: MetadataQueueStatus,
    pub candidates: Vec<Candidate>,
    pub cascades: Vec<MetadataQueueCascade<Resource>>,
    pub issues: Vec<MetadataQueueIssue>,
}

impl<Resource, Candidate> MetadataQueueEvidence<Resource, Candidate> {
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
    type Resource: Clone + Eq + Serialize;
    fn queue_point(&self) -> Option<QueuePoint<Self::Resource>>;
}
