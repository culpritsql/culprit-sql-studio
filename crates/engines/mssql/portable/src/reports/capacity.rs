//! SQL Server capacity records shared by interpretation and presentation.
use culprit_model::ErrorCode;
use culprit_model::Metric;
use culprit_model::SharedResourceIdentity;
use culprit_model::SourceState;
use culprit_model::StateSourceCoverage;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub enum ConfiguredLogRateScope {
    UserWorkloadGroup,
    UserResourcePool,
    DatabaseEngineInstance,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct ConfiguredLogRateEntry {
    pub scope: ConfiguredLogRateScope,
    pub bytes_per_second: Option<String>,
    pub title: String,
    pub explanation: String,
    pub metric: Metric,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct ConfiguredLogRateReport<NativeContext> {
    pub context: NativeContext,
    pub source_state: SourceState,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub observed_at: Option<String>,
    pub workload_group_id: Option<String>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<ConfiguredLogRateEntry>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct HyperscaleLogComponentEntry {
    pub observation_key: String,
    pub component_id: String,
    pub replica_id: Option<String>,
    pub file_id: Option<String>,
    pub current_max_log_rate_bps: String,
    pub catchup_rate_bps: String,
    pub catchup_distance_bytes: String,
    pub role: u8,
    pub role_desc: Option<String>,
    pub last_reported_time_without_offset: Option<String>,
    pub title: String,
    pub explanation: String,
    pub metrics: Vec<Metric>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct HyperscaleLogComponentReport<NativeContext> {
    pub context: NativeContext,
    pub native_source: StateSourceCoverage,
    pub source_state: SourceState,
    pub source_reason: Option<culprit_model::i18n::ReportText>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub presented_rows: u32,
    pub entries_limited: bool,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<HyperscaleLogComponentEntry>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PoolSettingField {
    pub key: String,
    pub label: String,
    pub native_value: Option<String>,
    pub unit: String,
    pub value: Option<String>,
    pub explanation: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PoolSettingsReport<Target, ObservationContext> {
    pub target: Option<Target>,
    pub elastic_pool: Option<SharedResourceIdentity>,
    pub elastic_pool_error: Option<ErrorCode>,
    pub member_database: Option<String>,
    pub logical_server: Option<String>,
    pub context: Option<ObservationContext>,
    pub native_source: Option<StateSourceCoverage>,
    pub source_state: SourceState,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub read_complete: bool,
    pub observed_at: Option<String>,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub fields: Vec<PoolSettingField>,
    pub limitations: Vec<String>,
    pub investigation: String,
    pub verify: String,
}
