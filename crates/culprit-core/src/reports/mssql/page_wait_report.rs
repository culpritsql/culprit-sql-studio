//! Page-target explanations reference observed waiters and metadata. They never assert transient latch ownership.
use crate::{
    ObservedWaitResource, SourceState,
    telemetry::{ActivityClient, ActivityKey, DefinitionPayload, DiagnosticEvidenceRef},
};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

mod activity;
pub use activity::PageWaitActivityEvidence;
mod participation;
pub use participation::{
    MAX_PAGE_WAIT_BLOCKING_CONTEXTS, PageWaitActivityReference, PageWaitBlockingBasis, PageWaitBlockingContext,
    PageWaitBlockingIssue, PageWaitBlockingParticipation, page_wait_blocking_participation,
};
mod writers;
pub use writers::{PageWaitWriterExplanation, PageWaitWriterReport};
mod holders;
pub use holders::{PageTaskHolderBound, PageTaskHolderExplanation, PageTaskHolderReport};

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
#[engine_owners(fixed = crate::engines::mssql::ID)]
pub struct PageWaitReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub title: String,
    pub summary: String,
    /// Authenticated original waiter context, independent of a later changed or missing request/page lookup.
    /// This records an incident; it establishes no current statement, physical target or latch ownership.
    pub recorded_incident: Option<PageWaitRecordedIncident>,
    pub limitations: Vec<String>,
    pub entries: Vec<PageWaitExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PageWaitRecordedIncident {
    pub original: DiagnosticEvidenceRef,
    pub observed_at: String,
    pub request: ActivityKey,
    pub resource: ObservedWaitResource,
    pub sql: DefinitionPayload,
    pub client: Option<ActivityClient>,
}

/// Earlier authenticated request context. Its clock describes Activity, not the later task wait.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PageWaitRecordedRequest {
    pub original: DiagnosticEvidenceRef,
    pub observed_at: String,
    pub request: ActivityKey,
    pub sql: DefinitionPayload,
    pub client: Option<ActivityClient>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PageWaitExplanation {
    pub observation_key: String,
    /// Small exact references also locate the bare native row in a scan without implementing proof hashing in UI.
    pub request_key: ActivityKey,
    /// A capture-local task reference distinguishes parallel waiters sharing a request and page. It does not
    /// establish a task generation, latch owner or continuity between independently observed task slots.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub task: Option<PageWaitTaskReference>,
    pub resource: ObservedWaitResource,
    /// Recorded earlier request SQL; it grants no current statement, task continuity or latch ownership.
    pub recorded_request: Option<PageWaitRecordedRequest>,
    /// Historical engine-reported blocking-session context from the authenticated original Activity frame.
    /// This never identifies the request that acquired a latch, a present owner or a page-writing cause.
    pub blocking: PageWaitBlockingParticipation,
    pub title: String,
    pub explanation: String,
    pub investigation: String,
    pub verify: String,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(crate::EngineOwners)]
pub struct PageWaitTaskReference {
    pub task_address: String,
    pub execution_context_id: u32,
}

impl From<&crate::telemetry::MssqlPageTaskWait> for PageWaitTaskReference {
    fn from(task: &crate::telemetry::MssqlPageTaskWait) -> Self {
        Self { task_address: task.task_address.clone(), execution_context_id: task.execution_context_id }
    }
}
