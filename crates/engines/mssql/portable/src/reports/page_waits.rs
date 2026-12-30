//! SQL Server page waits records shared by interpretation and presentation.
use culprit_model::ActivityKey;
use culprit_model::ActivityScopeBasis;
use culprit_model::NativeIdentity;
use culprit_model::SourceState;
use culprit_model::i18n::ReportText;
use culprit_model::plan::ActivityClient;
use culprit_model::plan::DefinitionPayload;
use culprit_model::request_code::{NameLookup, RequestCode};
use culprit_model::wait_resources::ObservedWaitResource;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct PageTaskHolderTargetCheck<NativeContext> {
    pub observed_at: String,
    pub target: Box<MappedPageTarget<NativeContext>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum PageWaitBlockingIssue {
    FrameUnavailable,
    NativeScopeUnqualified,
    ParallelTaskUnresolved,
    WaitOwnerUnavailable,
    OwnerGenerationUnavailable,
    OwnerContextUnavailable,
    SelfReference,
    MultipleOwnerContexts,
    ContextsLimited,
    ReadIncomplete,
    NativePopulationPartial,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitActivityReference<EvidenceRef> {
    pub activity: ActivityKey,
    pub statement: Option<NativeIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub evidence: Option<EvidenceRef>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitBlockingBasis<EvidenceRef, NativeContext> {
    pub source: String,
    pub context: NativeContext,
    pub native_epoch: Option<String>,
    pub observed_at: String,
    pub source_state: SourceState,
    pub read_complete: bool,
    pub waiter: PageWaitActivityReference<EvidenceRef>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitBlockingContext<EvidenceRef> {
    pub reference: PageWaitActivityReference<EvidenceRef>,
    pub scope: ActivityScopeBasis,
    pub state: String,
    pub command: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitBlockingParticipation<EvidenceRef, NativeContext, WaitOwner> {
    pub basis: Option<PageWaitBlockingBasis<EvidenceRef, NativeContext>>,
    /// The original engine verdict, including untracked owners and missing generations; no pointer interpretation.
    pub reported_owners: Vec<WaitOwner>,
    pub contexts: Vec<PageWaitBlockingContext<EvidenceRef>>,
    /// Number of positively matched captured contexts, including those withheld by the all-or-none bound.
    pub context_count: u32,
    pub issues: Vec<PageWaitBlockingIssue>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageWaitReport<EvidenceRef, NativeContext, WaitOwner> {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<ReportText>,
    pub title: ReportText,
    pub summary: String,
    /// Authenticated original waiter context, independent of a later changed or missing request/page lookup.
    /// This records an incident; it establishes no current statement, physical target or latch ownership.
    pub recorded_incident: Option<PageWaitRecordedIncident<EvidenceRef>>,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<PageWaitExplanation<EvidenceRef, NativeContext, WaitOwner>>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitRecordedIncident<EvidenceRef> {
    pub original: EvidenceRef,
    pub observed_at: String,
    pub request: ActivityKey,
    pub resource: ObservedWaitResource,
    pub sql: DefinitionPayload,
    /// What the request ran, if the server named no current statement.
    pub code: Option<RequestCode>,
    pub client: Option<ActivityClient>,
}

/// Earlier authenticated request context. Its clock describes Activity, not the later task wait.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitRecordedRequest<EvidenceRef> {
    pub original: EvidenceRef,
    pub observed_at: String,
    pub request: ActivityKey,
    pub sql: DefinitionPayload,
    /// What the request ran, if the server named no current statement.
    pub code: Option<RequestCode>,
    pub client: Option<ActivityClient>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitExplanation<EvidenceRef, NativeContext, WaitOwner> {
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
    pub recorded_request: Option<PageWaitRecordedRequest<EvidenceRef>>,
    /// Historical engine-reported blocking-session context from the authenticated original Activity frame.
    /// This never identifies the request that acquired a latch, a present owner or a page-writing cause.
    pub blocking: PageWaitBlockingParticipation<EvidenceRef, NativeContext, WaitOwner>,
    pub title: String,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitTaskReference {
    pub task_address: String,
    pub execution_context_id: u32,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum PageTargetIdentityBasis {
    DatabaseIncarnation,
    LocalDatabaseFileEpoch,
    /// The nondroppable tempdb primary file inside one verified native instance/process and database epoch.
    /// This is not a persistent file GUID, continuous page identity, latch owner or cause attribution.
    LocalTempdbPrimaryFileEpoch,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum PageWaitTargetKind {
    IndexLeaf,
    IndexBranch,
    HeapData,
    Pfs,
    Gam,
    Sgam,
    Iam,
    Unclassified,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct PageHeaderFacts {
    pub database_id: u32,
    pub file_id: u32,
    pub page_id: u32,
    pub header_version: Option<u32>,
    pub page_type: Option<u32>,
    pub level: Option<u32>,
    /// Native identifiers preserve signed representations; they are not nonnegative counters.
    pub object_id: Option<String>,
    pub index_id: Option<String>,
    pub partition_id: Option<String>,
    pub allocation_unit_id: Option<String>,
    pub lsn: Option<String>,
    pub next_file_id: Option<u32>,
    pub next_page_id: Option<u32>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct PageWaitObject {
    pub native: NativeIdentity,
    pub schema: String,
    pub name: String,
    pub index_name: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub enum PageTargetScope<NativeContext> {
    RequestDatabase,
    /// The native resource reader's authority is independent of the affected request's database.
    SharedResource {
        context: Box<NativeContext>,
    },
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq, culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
#[ts(export)]
pub struct MappedPageTarget<NativeContext> {
    pub scope: PageTargetScope<NativeContext>,
    pub identity_basis: PageTargetIdentityBasis,
    pub database: NativeIdentity,
    pub file: NativeIdentity,
    pub header: PageHeaderFacts,
    pub kind: PageWaitTargetKind,
    /// Missing catalog visibility preserves the header without inventing an object or index label.
    pub object: Option<PageWaitObject>,
    /// How to find the name of the object that the header numbers, if SQL Server didn't show it.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub object_lookup: Option<NameLookup>,
}

impl<EvidenceRef, NativeContext, WaitOwner> PageWaitBlockingParticipation<EvidenceRef, NativeContext, WaitOwner> {
    /// Earlier coordinator blockers do not identify owners of a later native task wait.
    pub fn task_unresolved() -> Self {
        Self { issues: vec![PageWaitBlockingIssue::ParallelTaskUnresolved], ..Self::unavailable() }
    }

    pub fn unavailable() -> Self {
        Self {
            basis: None,
            reported_owners: vec![],
            contexts: vec![],
            context_count: 0,
            issues: vec![PageWaitBlockingIssue::FrameUnavailable],
        }
    }

    /// Secondary immutable rows only; the original waiter already has its own admitted parent receipt.
    pub fn references(&self) -> impl Iterator<Item = &EvidenceRef> {
        self.contexts.iter().filter_map(|context| context.reference.evidence.as_ref())
    }
}
