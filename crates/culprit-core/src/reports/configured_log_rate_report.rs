//! Displayed configured limits preserve their native scopes and exact integer values.
use crate::{SourceState, telemetry::NativeReadContext};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub use culprit_mssql::configured_log_rates::{ConfiguredLogRateEntry, ConfiguredLogRateScope};

#[derive(Serialize, Deserialize, TS, Clone, Debug, crate::EngineOwners)]
#[ts(export)]
pub struct ConfiguredLogRateReport {
    pub context: NativeReadContext,
    pub source_state: SourceState,
    pub source_reason: Option<String>,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub observed_at: Option<String>,
    pub workload_group_id: Option<String>,
    pub title: String,
    pub summary: String,
    pub limitations: Vec<String>,
    pub entries: Vec<ConfiguredLogRateEntry>,
}
