//! A request that waits for another one to finish sending its results.
use crate::activity::{ActivityLock, ActivityWaitOwner, NativeBlockingOwnerContext};
use culprit_model::{
    ActivityKey,
    blocking::{OutputBlockingIssue, OutputBlockingStatus},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum OutputBlockingDependency<Relation> {
    /// Native blocker/session edge only. Exact held lock, mode and acquiring statement remain unknown.
    NativeSession,
    GrantedRelation {
        resource: Relation,
        requested_mode: String,
        granted_modes: Vec<String>,
    },
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct OutputBlockingCase<Relation> {
    pub key: String,
    pub observed_at: String,
    pub waiter: ActivityKey,
    pub owner: NativeBlockingOwnerContext,
    pub dependency: OutputBlockingDependency<Relation>,
    pub object_label: Option<String>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct OutputBlockingEvidence<Relation> {
    pub status: OutputBlockingStatus,
    pub cases: Vec<OutputBlockingCase<Relation>>,
    pub issues: Vec<OutputBlockingIssue>,
}

/// The native lock owner decides which dependency the captured lock recorded.
pub struct OutputPoint<'a, Relation> {
    pub observed_at: &'a str,
    pub owner: &'a NativeBlockingOwnerContext,
    pub kind: OutputBlockingDependency<Relation>,
}

pub trait OutputLock: ActivityLock {
    type Relation;
    fn output_for(
        &self,
        owner: &ActivityWaitOwner,
    ) -> std::result::Result<Option<OutputPoint<'_, Self::Relation>>, OutputBlockingIssue>;
}
