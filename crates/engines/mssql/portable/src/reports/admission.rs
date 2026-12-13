//! SQL Server admission records shared by interpretation and presentation.
use culprit_model::ActivityKey;
use culprit_model::NativeIdentity;
use culprit_model::SourceState;
use culprit_model::i18n::ReportText;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilerAdmissionReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<ReportText>,
    pub title: ReportText,
    pub summary: String,
    pub limitations: Vec<ReportText>,
    pub waiters: Vec<CompilerWaiterExplanation>,
    pub gateways: Vec<CompilerGatewayExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilerWaiterExplanation {
    pub observation_key: String,
    pub activity: ActivityKey,
    pub title: String,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct CompilerGatewayExplanation {
    pub observation_key: String,
    pub identity: NativeIdentity,
    pub title: String,
    pub explanation: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum GrantStatementRelationship {
    /// The current request's statement, which need not be the statement that acquired its reservation.
    ObservedCurrentStatement,
    Unresolved,
}
