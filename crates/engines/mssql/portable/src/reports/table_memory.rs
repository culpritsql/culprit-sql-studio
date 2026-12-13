//! SQL Server table memory records shared by interpretation and presentation.
use crate::plan::MssqlObjectIdentity;
use culprit_model::Metric;
use culprit_model::SourceOutcome;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct TableMemoryReport<NativeContext> {
    /// One indivisible original scope/target/clock; sharing withdraws it rather than manufacturing a masked owner.
    pub original: Option<TableMemoryOrigin<NativeContext>>,
    pub source: SourceOutcome,
    pub read_complete: bool,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub metrics: Vec<Metric>,
    pub limitations: Vec<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct TableMemoryOrigin<NativeContext> {
    pub context: NativeContext,
    pub target: MssqlObjectIdentity,
    pub metadata: MssqlTableMemoryMetadata,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct MssqlTableMemoryMetadata {
    pub observed_at: String,
    pub schema: String,
    pub name: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub memory_optimized: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub xtp_supported: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub dmv_permission: Option<bool>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub metadata_visible: Option<bool>,
    pub layout_available: bool,
}
