//! Portable metadata-queue and output-blocking evidence leaf types.

use serde::{Deserialize, Serialize};
use ts_rs::TS;

use crate::ActivityKey;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum MetadataQueueIssue {
    UnqualifiedOriginal,
    IncompleteRead,
    NativeDetailsNotRecorded,
    NativeVisibilityUnavailable,
    UnqualifiedParticipant,
    PointChanged,
    LockEvidenceLimited,
    /// The server holds more locks than Culprit lists.
    TooManyLocks,
    UnsupportedResource,
    UnknownModeOrEdge,
    MixedGrantedAndPending,
    PendingBlockerNotExposed,
    NativeLifetimeNotRecorded,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct MetadataQueueHolder {
    pub actor: ActivityKey,
    pub granted_modes: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct MetadataQueueAffected {
    pub actor: ActivityKey,
    pub requested_mode: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum MetadataQueueStatus {
    Observed,
    NotEstablished,
    Unavailable,
}

/// A same-object cohort is a candidate mechanism, never a native pending-blocker edge.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct MetadataQueueCandidateActor {
    pub actor: ActivityKey,
    pub modes: Vec<String>,
    pub durations: Vec<String>,
    pub requesting_events: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum OutputBlockingIssue {
    UnqualifiedOriginal,
    IncompleteRead,
    PointChanged,
    NativeDetailsNotRecorded,
    LockEvidenceLimited,
    OwnerContextMissing,
    UnknownRequestPopulation,
    MultipleCurrentRequests,
    UnqualifiedStatement,
    UnknownNativeWait,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum OutputBlockingStatus {
    Observed,
    NotEstablished,
    Unavailable,
}
