//! SQL Server memory records shared by interpretation and presentation.
use culprit_model::i18n::ReportText;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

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
