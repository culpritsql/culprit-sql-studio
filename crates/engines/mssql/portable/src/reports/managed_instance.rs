//! SQL Server managed instance records shared by interpretation and presentation.
use crate::reports::catalog::MssqlCatalogAvailability;
use culprit_model::SourceState;
use culprit_model::StateSourceCoverage;
use culprit_model::i18n::ReportText;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct ManagedInstanceResourceField {
    pub key: String,
    pub label: String,
    pub availability: MssqlCatalogAvailability,
    pub native_value: Option<String>,
    pub value: Option<String>,
    #[ts(as = "Option<String>")]
    pub missing_reason: Option<ReportText>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct ManagedInstanceResourceInterval {
    pub started_at: String,
    pub ended_at: String,
    pub fields: Vec<ManagedInstanceResourceField>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct ManagedInstanceResourceReport {
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub source_state: SourceState,
    pub native_source: Option<StateSourceCoverage>,
    pub read_complete: bool,
    pub from: Option<String>,
    pub until: Option<String>,
    /// Original native reader clock, never the publication head or latest represented interval.
    pub observed_at: Option<String>,
    pub native_rows: Option<u32>,
    pub recorded_rows: Option<u32>,
    pub observed_rows: u32,
    pub layout: Option<MssqlManagedInstanceResourceLayout>,
    pub intervals: Vec<ManagedInstanceResourceInterval>,
    pub limitations: Vec<String>,
    pub investigation: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[serde(deny_unknown_fields)]
#[ts(export)]
pub struct MssqlManagedInstanceResourceLayout {
    pub interval: MssqlCatalogAvailability,
    pub cpu: MssqlCatalogAvailability,
    pub virtual_core_count: MssqlCatalogAvailability,
    pub reserved_storage_mb: MssqlCatalogAvailability,
    pub storage_space_used_mb: MssqlCatalogAvailability,
    pub io_request: MssqlCatalogAvailability,
    pub io_bytes_read: MssqlCatalogAvailability,
    pub io_bytes_written: MssqlCatalogAvailability,
    pub resource_type: MssqlCatalogAvailability,
    pub resource_name: MssqlCatalogAvailability,
    pub sku: MssqlCatalogAvailability,
    pub hardware_generation: MssqlCatalogAvailability,
}
