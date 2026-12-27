//! SQL Server tuning records shared by interpretation and presentation.
use culprit_model::SourceOutcome;
use culprit_model::i18n::ReportText;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, Default, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub enum QueryStoreScope {
    /// The source positively established an unpartitioned native Query Store layout.
    Local,
    ReplicaGroup {
        id: String,
    },
    #[default]
    Unknown,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TuningReport {
    pub sources: Vec<SourceOutcome>,
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<TuningExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TuningExplanation {
    /// Exact native source and scope-sensitive row key in this capture. Neither is a query-definition reference.
    pub source: String,
    pub observation_key: String,
    /// Plan-reference scope for recommendations/forcing; each hint retains its own scope. None for options.
    pub scope: Option<QueryStoreScope>,
    pub title: ReportText,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}
