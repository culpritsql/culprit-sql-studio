//! SQL Server columnstore records shared by interpretation and presentation.
use crate::plan::MssqlObjectIdentity;
use culprit_model::Metric;
use culprit_model::SourceOutcome;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct ColumnstoreRowgroupEntry {
    pub observation_key: String,
    pub title: String,
    pub observed_at: String,
    pub partition_number: u32,
    pub row_group_id: u32,
    pub state: u8,
    pub metrics: Vec<Metric>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct ColumnstoreRowgroupReport<NativeContext> {
    pub context: NativeContext,
    pub target: MssqlColumnstoreTarget,
    pub source: SourceOutcome,
    pub read_complete: bool,
    pub native_rows: u32,
    pub observed_rows: u32,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub investigation: String,
    pub verify: String,
    pub entries: Vec<ColumnstoreRowgroupEntry>,
}

/// Native catalog selection within the explicitly chosen database route. The source must revalidate it;
/// this value alone authenticates neither an earlier capture nor a physical rowgroup generation.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct MssqlColumnstoreTarget {
    pub table: MssqlObjectIdentity,
    pub index_id: u32,
    pub table_modified_without_offset: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub partition_number: Option<u32>,
}
