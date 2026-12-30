//! A selected plan's object/index write access is distinct from physical-page contribution or latch ownership.

use super::{
    page_holders::{PageWaitRequestState, PageWriterTargetState},
    page_waits::MappedPageTarget,
};
use crate::plan::MssqlPageWriteAccess;
use culprit_model::coverage::SourceState;
use culprit_model::i18n::ReportText;
use culprit_model::{
    ActivityKey,
    identity::NativeIdentity,
    plan::{ActivityClient, DefinitionPayload},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum PageWriterRelation {
    TargetObjectWrite,
    ReadOnlyPlan,
    OtherTarget,
    /// It writes. The login can't see the name of the page's object, so nobody can tell whether it writes to that one.
    UnnamedTarget,
    Unsupported,
    Unavailable,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct PageWaitWriterReport<EvidenceRef, NativeContext, Maintenance> {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub original_page: EvidenceRef,
    /// Checked target from the original page observation, separate from the later target-state verdict.
    pub original_target: Box<MappedPageTarget<NativeContext>>,
    pub focus_key: String,
    pub target_state: Option<PageWriterTargetState>,
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<PageWaitWriterExplanation<EvidenceRef, Maintenance>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct PageWaitWriterExplanation<EvidenceRef, Maintenance> {
    pub parent: EvidenceRef,
    pub request: ActivityKey,
    pub statement: NativeIdentity,
    /// Fresh redacted payload and client labels only when exact request and native generation are qualified.
    pub sql: Option<DefinitionPayload>,
    pub client: Option<ActivityClient>,
    pub request_state: PageWaitRequestState,
    pub relation: PageWriterRelation,
    pub plan_identity: Option<NativeIdentity>,
    pub accesses: Vec<MssqlPageWriteAccess>,
    /// Current guarded SQL can identify maintenance syntax. This does not identify who acquired a latch or
    /// establish that this statement allocated earlier temporary objects or caused another request's wait.
    pub maintenance: Maintenance,
    pub title: ReportText,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}
