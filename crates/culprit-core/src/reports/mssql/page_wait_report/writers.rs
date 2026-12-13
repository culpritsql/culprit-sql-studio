//! A selected plan's object/index write access is distinct from physical-page contribution or latch ownership.

use culprit_mssql::request_work::page_waits::{
    PageWaitRequestState,
    writers::{MssqlPageWriteAccess, PageWriterRelation, PageWriterTargetState},
};

use culprit_mssql::request_work::page_waits::MappedPageTarget;

use culprit_model::coverage::SourceState;
use culprit_model::i18n::ReportText;
use culprit_model::{
    ActivityKey,
    identity::NativeIdentity,
    plan::{ActivityClient, DefinitionPayload},
};
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::maintenance::MaintenanceClassification;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct PageWaitWriterReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub original_page: DiagnosticEvidenceRef,
    /// Checked target from the original page observation, separate from the later target-state verdict.
    pub original_target: Box<MappedPageTarget>,
    pub focus_key: String,
    pub target_state: Option<PageWriterTargetState>,
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<PageWaitWriterExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct PageWaitWriterExplanation {
    pub parent: DiagnosticEvidenceRef,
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
    pub maintenance: MaintenanceClassification,
    pub title: ReportText,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}
