//! SQL Server page holders records shared by interpretation and presentation.
use super::page_waits::PageTaskHolderTargetCheck;
use culprit_model::ActivityKey;
use culprit_model::NativeIdentity;
use culprit_model::SourceState;
use culprit_model::i18n::ReportText;
use culprit_model::plan::DefinitionPayload;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

/// Native actors from one original Activity capture, without SQL, client details or copied counter bodies.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct ActivityRequestSelector {
    pub key: ActivityKey,
    pub statement_identity: NativeIdentity,
}

/// The requests of a poll that a question about waiting tasks names, in the order of their keys, and how many more there
/// were than it has room for.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
#[ts(export)]
pub struct AskedRequests {
    pub named: Vec<ActivityRequestSelector>,
    pub left_out: u32,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum PageTaskHolderRelation {
    QualifiedRequest,
    TaskOnly,
    NotReported,
    Sentinel,
    OtherDatabase,
    Changed,
    Ambiguous,
    SelfReference,
    Unavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct MssqlPageTaskIdentity {
    pub task_address: String,
    pub session_id: Option<u32>,
    pub request_id: Option<u32>,
    pub execution_context_id: u32,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct PageTaskHolderReport<EvidenceRef, NativeContext> {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub original_page: EvidenceRef,
    pub focus_key: String,
    pub target_state: Option<PageWriterTargetState>,
    pub final_target: Option<Box<PageTaskHolderTargetCheck<NativeContext>>>,
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<PageTaskHolderExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum PageTaskHolderBound {
    Before,
    After,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct PageTaskHolderExplanation {
    pub bound: PageTaskHolderBound,
    pub observed_at: String,
    pub request_state: PageWaitRequestState,
    pub wait_state: PageWaitRelation,
    pub relation: PageTaskHolderRelation,
    pub task: Option<MssqlPageTaskIdentity>,
    pub request: Option<ActivityKey>,
    pub statement_identity: Option<NativeIdentity>,
    pub statement: Option<DefinitionPayload>,
    pub title: ReportText,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum PageWriterTargetState {
    CurrentMapped,
    NoLongerObserved,
    ChangedTarget,
    /// The question was about a whole server, which has the page's catalog for one database only. The task still waited for
    /// the same page, so who holds it is known all the same.
    NotCompared,
    Unavailable,
}
impl PageWriterTargetState {
    /// Whether the wait at the end was still the one for the original page.
    pub fn is_still_the_page(self) -> bool {
        matches!(self, Self::CurrentMapped | Self::NotCompared)
    }
}

/// Whether the later native request still matches the originally observed generation and statement identity.
/// This is independent of whether its short-lived page wait remains active.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum PageWaitRequestState {
    SameStatement,
    Missing,
    Changed,
    Unverified,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum PageWaitRelation {
    OriginalObserved,
    NoLongerObserved,
    Different,
    Unqualified,
}
