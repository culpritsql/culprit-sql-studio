//! Exact allocation and catalog-file evidence is informational; unlike populations are never added together.
use crate::{CollectionTarget, ObservationReadContext};
use culprit_model::resources::FileScope;
pub use culprit_model::storage_summary::{StorageField, StorageFileSummary};
use culprit_model::{SourceOutcome, SourceState, StateSourceCoverage};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StorageEntry {
    pub source: String,
    pub observation_key: String,
    pub scope: FileScope,
    pub title: String,
    pub explanation: String,
    pub fields: Vec<StorageField>,
}
#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StorageReport {
    pub target: CollectionTarget,
    pub context: ObservationReadContext,
    pub native_sources: Vec<StateSourceCoverage>,
    pub sources: Vec<SourceOutcome>,
    pub source_state: SourceState,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub file_summary: Option<Box<StorageFileSummary>>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<StorageEntry>,
}
