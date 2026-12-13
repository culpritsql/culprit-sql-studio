//! SQL Server full text records shared by interpretation and presentation.
use crate::plan::MssqlObjectIdentity;
use culprit_model::Metric;
use culprit_model::SourceOutcome;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct FullTextPopulationEntry {
    pub observation_key: String,
    pub position: u32,
    pub observed_at: String,
    pub status: Option<i32>,
    pub summary: String,
    pub metrics: Vec<Metric>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct FullTextPopulationOrigin<NativeContext> {
    pub metadata: MssqlFullTextPopulationMetadata,
    pub context: NativeContext,
    pub target: MssqlFullTextPopulationTarget,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct FullTextPopulationReport<NativeContext> {
    pub original: Option<FullTextPopulationOrigin<NativeContext>>,
    pub source: SourceOutcome,
    pub read_complete: bool,
    pub native_rows: Option<u32>,
    pub observed_rows: u32,
    pub title: culprit_model::i18n::ReportText,
    pub summary: String,
    pub limitations: Vec<String>,
    pub investigation: String,
    pub verify: String,
    pub entries: Vec<FullTextPopulationEntry>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct MssqlFullTextPopulationMetadata {
    pub observed_at: String,
    #[serde(deserialize_with = "Option::deserialize")]
    pub schema: Option<String>,
    #[serde(deserialize_with = "Option::deserialize")]
    pub table: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct MssqlFullTextPopulationTarget {
    pub table: MssqlObjectIdentity,
    pub table_modified_without_offset: String,
    pub catalog_id: u32,
    pub unique_index_id: u32,
}

impl MssqlFullTextPopulationMetadata {
    pub fn is_valid(&self) -> bool {
        culprit_model::time::canonical_time(&self.observed_at).is_ok()
            && [&self.schema, &self.table]
                .into_iter()
                .all(|name| name.as_deref().is_none_or(|name| !name.is_empty() && name.len() <= 512))
    }
}
