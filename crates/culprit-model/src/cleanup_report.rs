//! Mechanisms describe native cleanup evidence without health grades, allocation ownership or inferred work rates.
use crate::i18n::ReportText;
use crate::{Metric, SourceOutcome, identity::NativeIdentity, resources::CleanupHorizon};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CleanupReference {
    pub source: String,
    pub observation_key: String,
    /// Retainer rows have no stored key. A UI joins their complete native identity without reimplementing hashing.
    pub identity: Option<NativeIdentity>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(crate::EngineOwners)]
#[engine_owners(api = crate)]
pub enum CleanupMechanism {
    SessionHorizon,
    ReplicationSlotHorizon,
    PreparedTransactionHorizon,
    PersistentVersionStore,
    SecondaryLowWatermark,
    OldestActiveTransaction,
    LongSnapshotScan,
    OnlineIndexRebuild,
    OldestAbortedTransaction,
    ConfirmedDatabaseTransaction,
    UnattributedVersioning,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CleanupBoundary {
    pub horizon: CleanupHorizon,
    /// Native visibility, metadata and comparable distances are all required. Never historical completeness.
    pub complete: bool,
    /// All ties among the observed comparable distances, not an exclusive owner or an unqualified global oldest.
    pub oldest_observed: Vec<CleanupReference>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CleanupExplanation {
    pub reference: CleanupReference,
    pub mechanisms: Vec<CleanupMechanism>,
    pub title: ReportText,
    pub explanation: ReportText,
    pub metrics: Vec<Metric>,
    pub investigation: ReportText,
    pub verify: ReportText,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[engine_owners(api = crate)]
pub struct CleanupReport {
    pub sources: Vec<SourceOutcome>,
    pub title: crate::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<ReportText>,
    pub boundaries: Vec<CleanupBoundary>,
    pub entries: Vec<CleanupExplanation>,
}
