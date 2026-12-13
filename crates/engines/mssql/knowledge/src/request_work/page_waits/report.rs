//! Page-target explanations reference observed waiters and metadata. They never assert transient latch ownership.
use culprit_model::i18n::ReportText;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use std::collections::BTreeSet;

use culprit_model::{
    ActivityKey, ActivityScopeBasis, Error, NativeIdentity, Result, SourceOutcome, SourceState, format, key,
    locate_error,
    plan::{ActivityClient, DefinitionPayload},
    t,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_protocol::{DiagnosticEvidenceRef, NativeReadContext, activity::ActivityWaitOwner};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{
    MAX_PAGE_WAIT_OBSERVATIONS, MappedPageTarget, MssqlPageTaskWait, PageIndexOperationRelation, PageIndexOperations,
    PageTargetIdentityBasis, PageTargetScope, PageWaitObservation, PageWaitRecheck, PageWaitRelation, PageWaitRequest,
    PageWaitRequestState, PageWaitResolution, PageWaitTargetKind,
};
use crate::catalog::index_operations::MssqlIndexCounter;

pub mod holders;
pub mod insert_hotspot;
mod leaf_position;
pub mod writers;

use leaf_position::LeafPosition;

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
pub struct PageWaitActivityReference {
    pub activity: ActivityKey,
    pub statement: Option<NativeIdentity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub evidence: Option<DiagnosticEvidenceRef>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitBlockingBasis {
    pub source: String,
    pub context: NativeReadContext,
    pub native_epoch: Option<String>,
    pub observed_at: String,
    pub source_state: SourceState,
    pub read_complete: bool,
    pub waiter: PageWaitActivityReference,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitBlockingContext {
    pub reference: PageWaitActivityReference,
    pub scope: ActivityScopeBasis,
    pub state: String,
    pub command: Option<String>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitBlockingParticipation {
    pub basis: Option<PageWaitBlockingBasis>,
    /// The original engine verdict, including untracked owners and missing generations; no pointer interpretation.
    pub reported_owners: Vec<ActivityWaitOwner>,
    pub contexts: Vec<PageWaitBlockingContext>,
    /// Number of positively matched captured contexts, including those withheld by the all-or-none bound.
    pub context_count: u32,
    pub issues: Vec<PageWaitBlockingIssue>,
}

impl PageWaitBlockingParticipation {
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
    pub fn references(&self) -> impl Iterator<Item = &DiagnosticEvidenceRef> {
        self.contexts.iter().filter_map(|context| context.reference.evidence.as_ref())
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, fixed = crate::ID)]
pub struct PageWaitReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub title: String,
    pub summary: String,
    /// Authenticated original waiter context, independent of a later changed or missing request/page lookup.
    /// This records an incident; it establishes no current statement, physical target or latch ownership.
    pub recorded_incident: Option<PageWaitRecordedIncident>,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<PageWaitExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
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
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct PageWaitRecordedRequest {
    pub original: DiagnosticEvidenceRef,
    pub observed_at: String,
    pub request: ActivityKey,
    pub sql: DefinitionPayload,
    pub client: Option<ActivityClient>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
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

impl From<&MssqlPageTaskWait> for PageWaitTaskReference {
    fn from(task: &MssqlPageTaskWait) -> Self {
        Self { task_address: task.task_address.clone(), execution_context_id: task.execution_context_id }
    }
}

struct ObservedPage<'a, Request> {
    observation: &'a PageWaitObservation<Request>,
    key: String,
    wait: WaitKind,
    investigation: Investigation,
    index: Option<IndexPoint<'a>>,
}

#[derive(Clone, Copy)]
enum WaitKind {
    Memory,
    Io,
}

#[derive(Clone, Copy)]
enum Investigation {
    Unresolved,
    Storage,
    TempdbSystemCatalog,
    MemoryTarget(PageWaitTargetKind),
    MemoryLeaf(LeafPosition),
}

impl Investigation {
    fn for_observation<Request>(observation: &PageWaitObservation<Request>, wait: WaitKind) -> Self {
        let Some(target) = &observation.target else {
            return Self::Unresolved;
        };
        if matches!(wait, WaitKind::Io) {
            Self::Storage
        } else if is_tempdb_system_catalog(target) {
            Self::TempdbSystemCatalog
        } else if let Some(position) = LeafPosition::from_target(target) {
            Self::MemoryLeaf(position)
        } else {
            Self::MemoryTarget(target.kind)
        }
    }
}

fn is_tempdb_system_catalog(target: &MappedPageTarget) -> bool {
    matches!(target.scope, PageTargetScope::SharedResource { .. })
        && target.header.database_id == 2
        && target.object.as_ref().is_some_and(|object| {
            object.schema.eq_ignore_ascii_case("sys") && object.name.to_ascii_lowercase().starts_with("sys")
        })
}

enum IndexPoint<'a> {
    Measured { waits: &'a str, milliseconds: &'a str, relation: PageIndexOperationRelation },
    Unknown { relation: PageIndexOperationRelation },
    Missing,
    Denied,
    Unavailable,
}

/// Validate page-wait observations and render explanations, delegating only original Activity lookups to the caller.
pub fn explain_observations<Request: PageWaitRequest, State>(
    observations: &[&PageWaitObservation<Request>],
    source: Option<&SourceOutcome>,
    resolve_incident: impl FnOnce() -> Result<(Option<PageWaitRecordedIncident>, State)>,
    mut resolve_entry: impl FnMut(
        &PageWaitObservation<Request>,
        &State,
    ) -> Result<(PageWaitBlockingParticipation, Option<PageWaitRecordedRequest>)>,
) -> Result<PageWaitReport> {
    let cases = validate(observations, source)?;
    let (recorded_incident, state) = resolve_incident()?;
    let entries = cases
        .into_iter()
        .map(|case| {
            let (blocking, recorded_request) = resolve_entry(case.observation, &state)?;
            Ok(render(case, blocking, recorded_request))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(PageWaitReport {
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        title: t!("view.page_waits.title"),
        summary: if observations.is_empty() {
            t!("view.page_waits.summary.empty")
        } else {
            t!(
                "view.page_waits.summary.observed",
                n = observations.len(),
                count = format::count(observations.len() as f64)
            )
        },
        recorded_incident,
        limitations: limitations(source, observations.iter().any(|row| row.index_operations.is_some())),
        entries,
    })
}

fn validate<'a, Request: PageWaitRequest>(
    observations: &[&'a PageWaitObservation<Request>],
    source: Option<&SourceOutcome>,
) -> Result<Vec<ObservedPage<'a, Request>>> {
    let expected_source =
        source.map(|source| source.source.as_str()).or_else(|| observations.first().map(|row| row.source.as_str()));
    let source_conflict = source.is_some_and(|source| {
        if observations.is_empty() {
            source.state == SourceState::Collected
        } else {
            matches!(source.state, SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable)
        }
    });
    if observations.len() > MAX_PAGE_WAIT_OBSERVATIONS || source_conflict {
        return Err(locate_error!(invalid()));
    }
    let mut keys = BTreeSet::new();
    observations
        .iter()
        .map(|observation| {
            if !observation.is_valid() || expected_source != Some(observation.source.as_str()) {
                return Err(locate_error!(invalid()));
            }
            let key = observation.key()?;
            if !keys.insert(key.clone()) {
                return Err(locate_error!(invalid()));
            }
            let wait = match observation.observed_wait().resource.kind {
                WaitResourceKind::MemoryPage => WaitKind::Memory,
                WaitResourceKind::PageIo => WaitKind::Io,
                _ => return Err(locate_error!(invalid())),
            };
            let index = observation.index_operations.as_ref().map(|point| index_point(point, wait));
            let investigation = Investigation::for_observation(observation, wait);
            Ok(ObservedPage { observation, key, wait, investigation, index })
        })
        .collect()
}

fn limitations(source: Option<&SourceOutcome>, has_index_points: bool) -> Vec<ReportText> {
    let mut limits = vec![
        ReportText::from(message!("view.page_waits.limit.ownership")),
        ReportText::from(message!("view.page_waits.limit.bounds")),
        ReportText::from(message!("view.page_waits.limit.clock")),
    ];
    if has_index_points {
        limits.push(ReportText::from(message!("view.page_waits.limit.index_counters")));
    }
    match source.map(|source| source.state) {
        None => limits.push(ReportText::from(message!("view.page_waits.limit.source_unknown"))),
        Some(SourceState::Partial) => limits.push(ReportText::from(message!("view.page_waits.limit.source_partial"))),
        Some(SourceState::Unavailable | SourceState::NotApplicable) => {
            limits.push(ReportText::from(message!("view.page_waits.limit.source_unavailable")))
        }
        Some(SourceState::Collected | SourceState::Empty) => {}
    }
    limits
}

fn render<Request: PageWaitRequest>(
    case: ObservedPage<'_, Request>,
    blocking: PageWaitBlockingParticipation,
    recorded_request: Option<PageWaitRecordedRequest>,
) -> PageWaitExplanation {
    let observation = case.observation;
    let (title, base) = match (case.wait, observation.task_wait.is_some()) {
        (WaitKind::Memory, false) => {
            (message!("view.page_waits.memory.title"), message!("view.page_waits.memory.explanation"))
        }
        (WaitKind::Memory, true) => (message!("view.page_waits.memory.title"), message!("view.page_waits.task.memory")),
        (WaitKind::Io, false) => (message!("view.page_waits.io.title"), message!("view.page_waits.io.explanation")),
        (WaitKind::Io, true) => (message!("view.page_waits.io.title"), message!("view.page_waits.task.io")),
    };
    let mut details = vec![base];
    if let Some(task) = &observation.task_wait {
        details.push(message!(
            "view.page_waits.task.context",
            context = MessageValue::Digits(task.execution_context_id.to_string())
        ));
    }
    if let Some(target) = &observation.target {
        details.push(Message::catalog(kind_message(target.kind), &[]));
        if let Investigation::MemoryLeaf(position) = case.investigation {
            let message = match position {
                LeafPosition::End => key!("view.page_waits.leaf.end"),
                LeafPosition::Followed => key!("view.page_waits.leaf.followed"),
            };
            details.push(Message::catalog(message, &[]));
        }
        if target.identity_basis == PageTargetIdentityBasis::LocalTempdbPrimaryFileEpoch {
            details.push(message!("view.page_waits.target.primary_file_epoch"));
        }
        if let Some(object) = &target.object {
            details.push(if let Some(index) = &object.index_name {
                message!(
                    "view.page_waits.target.index",
                    schema = object.schema.as_str(),
                    object = object.name.as_str(),
                    index = index.as_str()
                )
            } else {
                message!(
                    "view.page_waits.target.object",
                    schema = object.schema.as_str(),
                    object = object.name.as_str()
                )
            });
            if matches!(case.investigation, Investigation::TempdbSystemCatalog) {
                details.push(message!(
                    "view.page_waits.tempdb_catalog.detail",
                    schema = object.schema.as_str(),
                    object = object.name.as_str()
                ));
            }
        }
    } else {
        details.push(Message::catalog(unresolved_message(observation.resolution), &[]));
    }
    details.push(Message::catalog(
        recheck_message(observation.after_check.as_ref().or(observation.before_check.as_ref())),
        &[],
    ));
    if let Some(point) = &case.index {
        render_index_point(&mut details, point, case.wait);
    }
    render_blocking(&blocking, &mut details);
    let investigation = Message::catalog(investigation_message(case.investigation), &[]);
    PageWaitExplanation {
        observation_key: case.key,
        request_key: observation.request.key().clone(),
        task: observation.task_wait.as_ref().map(Into::into),
        resource: observation.resource.clone(),
        recorded_request,
        blocking,
        title: title.render(),
        explanation: Message::paragraph(details).into(),
        investigation: investigation.into(),
        verify: match case.investigation {
            Investigation::TempdbSystemCatalog => message!("view.page_waits.verify.tempdb_catalog"),
            Investigation::MemoryTarget(
                PageWaitTargetKind::Pfs | PageWaitTargetKind::Gam | PageWaitTargetKind::Sgam | PageWaitTargetKind::Iam,
            ) => message!("view.page_waits.verify.allocation"),
            _ => message!("view.page_waits.verify"),
        }
        .into(),
    }
}

fn render_blocking(blocking: &PageWaitBlockingParticipation, details: &mut Vec<Message>) {
    if !blocking.contexts.is_empty()
        && let Some(basis) = &blocking.basis
    {
        details.push(message!(
            "view.page_waits.blocking.observed",
            n = blocking.contexts.len(),
            count = MessageValue::Digits(blocking.contexts.len().to_string()),
            at = MessageValue::Timestamp(basis.observed_at.clone())
        ));
        details.push(message!("view.page_waits.blocking.historical"));
    }
    for issue in &blocking.issues {
        let message = match issue {
            PageWaitBlockingIssue::FrameUnavailable => key!("view.page_waits.blocking.frame_unavailable"),
            PageWaitBlockingIssue::NativeScopeUnqualified => key!("view.page_waits.blocking.scope_unqualified"),
            PageWaitBlockingIssue::ParallelTaskUnresolved => key!("view.page_waits.blocking.task_unresolved"),
            PageWaitBlockingIssue::WaitOwnerUnavailable => key!("view.page_waits.blocking.owner_unavailable"),
            PageWaitBlockingIssue::OwnerGenerationUnavailable => {
                key!("view.page_waits.blocking.generation_unavailable")
            }
            PageWaitBlockingIssue::OwnerContextUnavailable => key!("view.page_waits.blocking.context_unavailable"),
            PageWaitBlockingIssue::SelfReference => key!("view.page_waits.blocking.self_reference"),
            PageWaitBlockingIssue::MultipleOwnerContexts => key!("view.page_waits.blocking.multiple_requests"),
            PageWaitBlockingIssue::ContextsLimited => key!("view.page_waits.blocking.contexts_limited"),
            PageWaitBlockingIssue::ReadIncomplete => key!("view.page_waits.blocking.read_incomplete"),
            PageWaitBlockingIssue::NativePopulationPartial => key!("view.page_waits.blocking.population_partial"),
        };
        details.push(Message::catalog(message, &[]));
    }
}

fn index_point(point: &PageIndexOperations, wait: WaitKind) -> IndexPoint<'_> {
    match point {
        PageIndexOperations::Observed { counters, relation, .. } => {
            let (count, milliseconds) = match wait {
                WaitKind::Memory => (MssqlIndexCounter::PageLatchWaits, MssqlIndexCounter::PageLatchWaitMs),
                WaitKind::Io => (MssqlIndexCounter::PageIoLatchWaits, MssqlIndexCounter::PageIoLatchWaitMs),
            };
            match (counters.counter(count), counters.counter(milliseconds)) {
                (Some(waits), Some(milliseconds)) => IndexPoint::Measured { waits, milliseconds, relation: *relation },
                _ => IndexPoint::Unknown { relation: *relation },
            }
        }
        PageIndexOperations::Missing => IndexPoint::Missing,
        PageIndexOperations::PermissionDenied => IndexPoint::Denied,
        PageIndexOperations::Unavailable => IndexPoint::Unavailable,
    }
}

fn render_index_point(details: &mut Vec<Message>, point: &IndexPoint<'_>, wait: WaitKind) {
    let relation = match point {
        IndexPoint::Measured { waits, milliseconds, relation } => {
            let message = match wait {
                WaitKind::Memory => key!("view.page_waits.index.memory"),
                WaitKind::Io => key!("view.page_waits.index.io"),
            };
            details.push(Message::catalog(
                message,
                &[
                    ("waits", MessageValue::Digits((*waits).to_owned())),
                    ("milliseconds", MessageValue::Digits((*milliseconds).to_owned())),
                ],
            ));
            Some(*relation)
        }
        IndexPoint::Unknown { relation } => {
            details.push(match wait {
                WaitKind::Memory => message!("view.page_waits.index.memory_unknown"),
                WaitKind::Io => message!("view.page_waits.index.io_unknown"),
            });
            Some(*relation)
        }
        IndexPoint::Missing => {
            details.push(message!("view.page_waits.index.missing"));
            None
        }
        IndexPoint::Denied => {
            details.push(message!("view.page_waits.index.denied"));
            None
        }
        IndexPoint::Unavailable => {
            details.push(message!("view.page_waits.index.unavailable"));
            None
        }
    };
    match relation {
        Some(PageIndexOperationRelation::ChangedTarget) => details.push(message!("view.page_waits.index.changed")),
        Some(PageIndexOperationRelation::UnverifiedTarget) => {
            details.push(message!("view.page_waits.index.unverified"))
        }
        Some(PageIndexOperationRelation::CheckedTarget) | None => {}
    }
}

fn kind_message(kind: PageWaitTargetKind) -> &'static str {
    match kind {
        PageWaitTargetKind::IndexLeaf => key!("view.page_waits.kind.leaf"),
        PageWaitTargetKind::IndexBranch => key!("view.page_waits.kind.branch"),
        PageWaitTargetKind::HeapData => key!("view.page_waits.kind.heap"),
        PageWaitTargetKind::Pfs => key!("view.page_waits.kind.pfs"),
        PageWaitTargetKind::Gam => key!("view.page_waits.kind.gam"),
        PageWaitTargetKind::Sgam => key!("view.page_waits.kind.sgam"),
        PageWaitTargetKind::Iam => key!("view.page_waits.kind.iam"),
        PageWaitTargetKind::Unclassified => key!("view.page_waits.kind.unclassified"),
    }
}

fn unresolved_message(resolution: PageWaitResolution) -> &'static str {
    match resolution {
        PageWaitResolution::OutsideDatabase => key!("view.page_waits.unresolved.outside_database"),
        PageWaitResolution::Unsupported => key!("view.page_waits.unresolved.unsupported"),
        PageWaitResolution::PermissionDenied => key!("view.page_waits.unresolved.permission_denied"),
        PageWaitResolution::Unavailable => key!("view.page_waits.unresolved.unavailable"),
        PageWaitResolution::ChangedMetadata => key!("view.page_waits.unresolved.changed_metadata"),
        PageWaitResolution::UnverifiedSource => key!("view.page_waits.unresolved.unverified_source"),
        PageWaitResolution::UnrecognizedAddress => key!("view.page_waits.unresolved.unrecognized_address"),
        PageWaitResolution::Limit => key!("view.page_waits.unresolved.limit"),
        // is_valid rejects an observed-at-both-bounds row without its native target.
        PageWaitResolution::ObservedAtBothBounds => key!("view.page_waits.unresolved.unavailable"),
    }
}

fn recheck_message(check: Option<&PageWaitRecheck>) -> &'static str {
    let Some(check) = check else {
        return key!("view.page_waits.recheck.unavailable");
    };
    match check.request {
        PageWaitRequestState::Missing => key!("view.page_waits.recheck.missing"),
        PageWaitRequestState::Changed => key!("view.page_waits.recheck.changed"),
        PageWaitRequestState::Unverified => key!("view.page_waits.recheck.unverified"),
        PageWaitRequestState::SameStatement => match check.wait {
            PageWaitRelation::OriginalObserved => key!("view.page_waits.recheck.original_observed"),
            PageWaitRelation::NoLongerObserved => key!("view.page_waits.recheck.no_longer_observed"),
            PageWaitRelation::Different => key!("view.page_waits.recheck.different"),
            PageWaitRelation::Unqualified => key!("view.page_waits.recheck.unqualified"),
        },
    }
}

fn investigation_message(investigation: Investigation) -> &'static str {
    match investigation {
        Investigation::Unresolved => key!("view.page_waits.investigation.unresolved"),
        Investigation::Storage => key!("view.page_waits.investigation.io"),
        Investigation::TempdbSystemCatalog => key!("view.page_waits.investigation.tempdb_catalog"),
        Investigation::MemoryLeaf(_) => key!("view.page_waits.investigation.leaf_position"),
        Investigation::MemoryTarget(kind) => match kind {
            PageWaitTargetKind::IndexLeaf => key!("view.page_waits.investigation.leaf"),
            PageWaitTargetKind::IndexBranch => key!("view.page_waits.investigation.branch"),
            PageWaitTargetKind::HeapData => key!("view.page_waits.investigation.heap"),
            PageWaitTargetKind::Pfs => key!("view.page_waits.investigation.pfs"),
            PageWaitTargetKind::Gam => key!("view.page_waits.investigation.gam"),
            PageWaitTargetKind::Sgam => key!("view.page_waits.investigation.sgam"),
            PageWaitTargetKind::Iam => key!("view.page_waits.investigation.iam"),
            PageWaitTargetKind::Unclassified => key!("view.page_waits.investigation.unclassified"),
        },
    }
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.page_waits.invalid_capture"))
}

#[cfg(test)]
mod tests {
    use super::super::PageWaitAddress;
    use super::*;
    use crate::activity::MssqlActivityPoint;
    use culprit_model::{NativeActivityIdentity, SourceId};
    use culprit_protocol::activity::{ActivityBlockingStatus, ActivityCounters, ActivityWait, UnknownWaitOwner};

    #[test]
    fn unresolved_scope_permissions_and_reuse_preserve_original_waiter_without_a_current_target() {
        let resource = ObservedWaitResource {
            kind: WaitResourceKind::MemoryPage,
            native: NativeIdentity::new("7:1:4144").qualified("source", "native-request-wait-resource"),
        };
        let statement = DefinitionPayload::sql_with_grammar(
            "SELECT payload FROM app.orders WHERE customer=9264",
            culprit_mssql_portable::PROFILE.grammar(),
        );
        let request = MssqlActivityPoint {
            blocking_status: ActivityBlockingStatus::Known,
            last_request_age_ms: None,
            transaction_age_ms: None,
            open_transactions: Some(0),
            session_counters: ActivityCounters::default(),
            request_counters: Some(ActivityCounters::default()),
            session: None,
            key: ActivityKey {
                session: NativeActivityIdentity { id: "61".into(), generation: "native-login-1".into() },
                request: Some(NativeActivityIdentity { id: "0".into(), generation: "native-request-1".into() }),
                transaction: None,
            },
            idle: false,
            scope: ActivityScopeBasis::RequestDatabase,
            state: "suspended".into(),
            database: Some("shop".into()),
            command: None,
            elapsed_ms: None,
            waiting_on_lock: None,
            wait: Some(ActivityWait {
                class: None,
                identified_resources: vec![resource.clone()],
                native_type: Some("PAGELATCH_EX".into()),
                elapsed_ms: Some("1".into()),
                owners: vec![ActivityWaitOwner::Unknown {
                    native_id: "-5".into(),
                    reason: UnknownWaitOwner::UntrackedLatch,
                }],
                resources: None,
            }),
            query_hash: None,
            statement_identity: None,
            client: Some(ActivityClient { application: Some("private-app-label".into()), user: None, host: None }),
            statement,
            statement_maintenance: None,
        };
        let source = SourceOutcome {
            source: SourceId::parse("native page observations").expect("a valid source identifier"),
            state: SourceState::Partial,
            reason: None,
        };
        for resolution in [
            PageWaitResolution::OutsideDatabase,
            PageWaitResolution::Unsupported,
            PageWaitResolution::PermissionDenied,
            PageWaitResolution::Unavailable,
            PageWaitResolution::ChangedMetadata,
            PageWaitResolution::UnverifiedSource,
            PageWaitResolution::UnrecognizedAddress,
            PageWaitResolution::Limit,
        ] {
            let row = PageWaitObservation {
                task_wait: None,
                source: "native page observations".into(),
                observed_from: "2026-11-13T10:00:00.1Z".into(),
                observed_until: "2026-11-13T10:00:00.9Z".into(),
                request: request.clone(),
                before_check: Some(PageWaitRecheck {
                    observed_at: "2026-11-13T10:00:00.2Z".into(),
                    request: PageWaitRequestState::SameStatement,
                    wait: PageWaitRelation::OriginalObserved,
                }),
                after_check: Some(PageWaitRecheck {
                    observed_at: "2026-11-13T10:00:00.8Z".into(),
                    request: PageWaitRequestState::SameStatement,
                    wait: PageWaitRelation::OriginalObserved,
                }),
                statement_identity: None,
                plan_identity: None,
                index_operations: None,
                resource: resource.clone(),
                observed_address: Some(PageWaitAddress { database_id: 7, file_id: 1, page_id: 4144 }),
                resolution,
                target: None,
            };
            assert!(row.is_valid());
            let report = explain_observations(
                &[&row],
                Some(&source),
                || Ok((None, ())),
                |_, _| Ok((PageWaitBlockingParticipation::unavailable(), None)),
            )
            .unwrap();
            assert_eq!(report.entries[0].observation_key, row.key().unwrap());
            assert_eq!(report.entries[0].request_key, row.request.key);
            assert!(
                report.entries[0].explanation.contains(&culprit_model::i18n::t(unresolved_message(resolution), &[]))
            );
            assert!(!report.entries[0].explanation.contains("app.orders"));
            assert_eq!(report.entries[0].investigation, t!("view.page_waits.investigation.unresolved"));
        }
    }
}
