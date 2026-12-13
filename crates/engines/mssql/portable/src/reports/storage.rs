//! SQL Server storage records shared by interpretation and presentation.
use culprit_model::SourceOutcome;
use culprit_model::SourceState;
use culprit_model::StateSourceCoverage;
use culprit_model::resources::FileScope;
use culprit_model::storage_summary::StorageField;
use culprit_model::storage_summary::StorageFileSummary;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StorageEntry {
    pub source: String,
    pub observation_key: String,
    pub scope: FileScope,
    pub title: String,
    pub explanation: String,
    pub fields: Vec<StorageField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct StorageReport<Target, ObservationContext> {
    pub target: Target,
    pub context: ObservationContext,
    pub native_sources: Vec<StateSourceCoverage>,
    pub sources: Vec<SourceOutcome>,
    pub source_state: SourceState,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub file_summary: Option<Box<StorageFileSummary>>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<StorageEntry>,
}
