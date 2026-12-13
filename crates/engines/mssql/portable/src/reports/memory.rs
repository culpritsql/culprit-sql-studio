//! SQL Server memory records shared by interpretation and presentation.
use culprit_model::MeasurementScope;
use culprit_model::SourceState;
use culprit_model::StateSourceCoverage;
use culprit_model::i18n::ReportText;
use culprit_model::measurement::CounterUnit;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MemoryClerkField {
    pub key: String,
    /// The localized label includes the native unit; value retains exact unformatted digits.
    pub label: String,
    pub value: Option<String>,
    pub unit: CounterUnit,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct MemoryClerkEntry {
    pub observation_key: String,
    pub scope: MeasurementScope,
    pub clerk_type: String,
    pub name: String,
    pub memory_node_id: String,
    pub explanation: String,
    pub fields: Vec<MemoryClerkField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct MemoryClerkReport<ObservationContext> {
    /// A read interval is not a per-group timestamp or an allocation lifetime.
    pub context: Option<ObservationContext>,
    /// Original native coverage is independent from missing retained bodies and presentation limits.
    pub native_source: Option<StateSourceCoverage>,
    pub source_state: Option<SourceState>,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    /// None when a snapshot retained no original body-completion declaration.
    pub read_complete: Option<bool>,
    /// Native group rows, never the sum of clerk_count or allocation dimensions.
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<MemoryClerkEntry>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TempdbMetadataMemoryEntry {
    pub observation_key: String,
    pub observed_at: String,
    pub native_consumer_id: String,
    pub native_type_code: String,
    pub native_type_name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub description: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub allocated_bytes: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub used_bytes: Option<String>,
    pub explanation: String,
    pub investigation: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TempdbMetadataMemoryReport<ObservationContext> {
    pub context: ObservationContext,
    pub native_source: StateSourceCoverage,
    pub source_state: SourceState,
    pub read_complete: bool,
    #[serde(deserialize_with = "Option::deserialize")]
    pub metadata_enabled: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub feature_observed_at: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub tempdb_created_without_offset: Option<String>,
    /// Source rows include the independent native feature point; they are not consumer totals.
    pub native_rows: u32,
    pub observed_rows: u32,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<TempdbMetadataMemoryEntry>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub enum OutputGrantRetentionStatus {
    Observed,
    NotEstablished,
    ContextUnavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct OutputGrantRetentionReport {
    pub status: OutputGrantRetentionStatus,
    pub subject_key: Option<String>,
    pub memory: culprit_model::reports::memory_participants::MemoryParticipantsReport,
    pub summary: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
    pub limitations: Vec<ReportText>,
}
