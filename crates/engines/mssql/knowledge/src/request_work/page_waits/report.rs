//! Page-target explanations reference observed waiters and metadata. They never assert transient latch ownership.
use culprit_check_kit::presentation::statement::how_to_find_the_name;
use culprit_model::Counter;
use culprit_model::i18n::ReportText;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
    request_code::NameLookup,
};
use culprit_protocol::activity::{ActivityLock, ActivityWaitOwner, NativeSessionDetails, RequestPoint};
use std::collections::BTreeSet;

use culprit_model::{
    Error, Result, SourceOutcome, SourceState, format, key, locate_error, t, wait_resources::WaitResourceKind,
};

use super::writers::PageWriterTargetState;
use super::{
    MAX_PAGE_WAIT_OBSERVATIONS, MappedPageTarget, MssqlPageTaskWait, PageIndexOperationRelation, PageIndexOperations,
    PageTargetIdentityBasis, PageWaitObservation, PageWaitRecheck, PageWaitRelation, PageWaitRequest,
    PageWaitRequestState, PageWaitResolution, PageWaitTargetKind, busy_page::PageContent,
};
use crate::catalog::index_operations::MssqlIndexCounter;

pub mod activity;
pub use activity::explain;
pub mod holders;
pub mod incident;
pub mod insert_hotspot;
mod leaf_position;
pub mod writers;

/// A page follow-up describes the original local database and page source. Empty and unavailable
/// sources cannot supply a native row. A claimed complete read with a missing row stays partial.
fn accepts_follow_up<Row>(
    participant: &culprit_protocol::activity::ActivityRequestFocus<Row>,
    page: &culprit_protocol::DiagnosticEvidenceRef,
    context: &culprit_protocol::NativeReadContext,
    source: Option<&SourceOutcome>,
    has_observation: bool,
) -> bool {
    context.has_qualified_local_owner()
        && context.target == participant.target
        && context.partition == participant.partition
        && context.database_writable == participant.database_writable
        && source.is_none_or(|outcome| {
            matches!(&page.native_key, culprit_protocol::NativeRecordIdentity::Operational { source, .. } if **source == *outcome.source)
            && (!has_observation || matches!(outcome.state, SourceState::Collected | SourceState::Partial))
        })
}

fn follow_up_state(has_observation: bool, source: Option<&SourceOutcome>) -> Option<SourceState> {
    source.map(|source| source.state).map(|state| {
        if !has_observation && matches!(state, SourceState::Collected | SourceState::Empty) {
            SourceState::Partial
        } else {
            state
        }
    })
}

use leaf_position::LeafPosition;

pub use culprit_mssql_portable::reports::page_waits::{PageWaitBlockingIssue, PageWaitTaskReference};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.page_waits.title"));

pub type PageWaitActivityReference =
    culprit_mssql_portable::reports::page_waits::PageWaitActivityReference<culprit_protocol::DiagnosticEvidenceRef>;

pub type PageWaitBlockingBasis = culprit_mssql_portable::reports::page_waits::PageWaitBlockingBasis<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::NativeReadContext,
>;

pub type PageWaitBlockingContext =
    culprit_mssql_portable::reports::page_waits::PageWaitBlockingContext<culprit_protocol::DiagnosticEvidenceRef>;

pub type PageWaitBlockingParticipation = culprit_mssql_portable::reports::page_waits::PageWaitBlockingParticipation<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::NativeReadContext,
    ActivityWaitOwner,
>;

pub type PageWaitReport = culprit_mssql_portable::reports::page_waits::PageWaitReport<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::NativeReadContext,
    ActivityWaitOwner,
>;

pub type PageWaitRecordedIncident =
    culprit_mssql_portable::reports::page_waits::PageWaitRecordedIncident<culprit_protocol::DiagnosticEvidenceRef>;

pub type PageWaitRecordedRequest =
    culprit_mssql_portable::reports::page_waits::PageWaitRecordedRequest<culprit_protocol::DiagnosticEvidenceRef>;

pub type PageWaitExplanation = culprit_mssql_portable::reports::page_waits::PageWaitExplanation<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::NativeReadContext,
    ActivityWaitOwner,
>;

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
    index: Option<IndexPoint>,
}

#[derive(Clone, Copy)]
enum WaitKind {
    Memory,
    Io,
}

enum Investigation {
    Unresolved,
    Storage,
    /// What the page is for says what to change.
    Content {
        explained: Message,
        advice: Message,
    },
    MemoryTarget(PageWaitTargetKind),
    MemoryLeaf(LeafPosition),
    /// The page is known, and what the requests did with it isn't.
    NextWait,
}

impl Investigation {
    fn for_observation<Request>(observation: &PageWaitObservation<Request>, wait: WaitKind) -> Self {
        let Some(content) = observation.content() else { return Self::Unresolved };
        if matches!(wait, WaitKind::Io) {
            return Self::Storage;
        }
        if let Some(advice) = content.advice() {
            return Self::Content { explained: content.explain(), advice };
        }
        match (&observation.target, content) {
            (Some(target), _) => {
                LeafPosition::from_target(target).map_or(Self::MemoryTarget(target.kind), Self::MemoryLeaf)
            }
            (None, PageContent::FreeSpace { kind, .. }) => Self::MemoryTarget(kind),
            (None, _) => Self::NextWait,
        }
    }
}

enum IndexPoint {
    Measured { waits: Counter, milliseconds: Counter, relation: PageIndexOperationRelation },
    Unknown { relation: PageIndexOperationRelation },
    Missing,
    Denied,
    Unavailable,
}

/// Use only the admitted original Activity frame. A page scan without one cannot reconstruct
/// SQL, owner context or a recorded incident from the later sample.
pub fn explain_observations<N: NativeSessionDetails, L: ActivityLock, Source>(
    observations: &[&PageWaitObservation<RequestPoint<N, L>>],
    source: Option<&SourceOutcome>,
    activity: Option<activity::PageActivity<'_, RequestPoint<N, L>, Source>>,
) -> Result<PageWaitReport> {
    let cases = validate(observations, source)?;
    let recorded_incident = activity.as_ref().and_then(activity::PageActivity::recorded_incident);
    let refused =
        activity.as_ref().map(|original| original.task_refusals(observations)).transpose()?.unwrap_or_default();
    let entries = cases
        .into_iter()
        .map(|case| {
            let (blocking, recorded_request) = match &activity {
                Some(original) => original.entry(case.observation, &refused)?,
                None => (PageWaitBlockingParticipation::unavailable(), None),
            };
            Ok(render(case, blocking, recorded_request))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(PageWaitReport {
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(SourceOutcome::report_reason),
        title: REPORT_TITLE.display(),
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

fn waiters_only() -> Message {
    message!("view.page_waits.limit.ownership")
}

fn limitations(source: Option<&SourceOutcome>, has_index_points: bool) -> Vec<ReportText> {
    let mut limits = vec![
        ReportText::from(waiters_only()),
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
    if observation.task_wait.is_none() && observation.request.was_between_statements() {
        details.push(message!("view.page_waits.no_statement"));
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
            details.push(object_detail(object));
        }
        details.extend(target.object_lookup.as_ref().into_iter().flat_map(unnamed_object));
        if let Investigation::Content { explained, .. } = &case.investigation {
            details.push(explained.clone());
        }
    } else if let Some(page) = read_once(observation) {
        details.extend(page);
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
    let verify = match case.investigation {
        Investigation::Content { .. } => message!("view.page_waits.page.verify"),
        Investigation::MemoryTarget(
            PageWaitTargetKind::Pfs | PageWaitTargetKind::Gam | PageWaitTargetKind::Sgam | PageWaitTargetKind::Iam,
        ) => message!("view.page_waits.verify.allocation"),
        _ => message!("view.page_waits.verify"),
    };
    PageWaitExplanation {
        observation_key: case.key,
        request_key: observation.request.key().clone(),
        task: observation.task_wait.as_ref().map(Into::into),
        resource: observation.resource.clone(),
        recorded_request,
        blocking,
        title: title.render(),
        explanation: Message::paragraph(details).into(),
        investigation: investigation_message(case.investigation).into(),
        verify: verify.into(),
    }
}

fn render_blocking(blocking: &PageWaitBlockingParticipation, details: &mut Vec<Message>) {
    details.extend(blocking.reported_owners.iter().filter_map(ActivityWaitOwner::session).map(|named| {
        message!("view.page_waits.blocking.named", session = named.id.as_str(), login = named.generation.as_str())
    }));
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

fn index_point(point: &PageIndexOperations, wait: WaitKind) -> IndexPoint {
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

fn render_index_point(details: &mut Vec<Message>, point: &IndexPoint, wait: WaitKind) {
    let relation = match point {
        IndexPoint::Measured { waits, milliseconds, relation } => {
            let message = match wait {
                WaitKind::Memory => key!("view.page_waits.index.memory"),
                WaitKind::Io => key!("view.page_waits.index.io"),
            };
            details.push(Message::catalog(
                message,
                &[
                    ("waits", MessageValue::Digits((*waits).into())),
                    ("milliseconds", MessageValue::Digits((*milliseconds).into())),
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

/// What a page is that was read only once, and how anybody knows it.
fn read_once<Request>(observation: &PageWaitObservation<Request>) -> Option<Vec<Message>> {
    let content = observation.content()?;
    let mut details = vec![content.explain()];
    details.extend(observation.object_lookup().map(how_to_find_the_name));
    details.extend(observation.how_owner_is_known(&content));
    Some(details)
}

fn object_detail(object: &culprit_mssql_portable::reports::page_waits::PageWaitObject) -> Message {
    if let Some(index) = &object.index_name {
        message!(
            "view.page_waits.target.index",
            schema = object.schema.as_str(),
            object = object.name.as_str(),
            index = index.as_str()
        )
    } else {
        message!("view.page_waits.target.object", schema = object.schema.as_str(), object = object.name.as_str())
    }
}

/// What a login learns that may not see the object of the page.
fn unnamed_object(lookup: &NameLookup) -> [Message; 2] {
    [message!("view.page_waits.page.unknown"), how_to_find_the_name(lookup)]
}

/// How anybody knew that it's still the same page, if the login sees no more of its object than its number.
fn known_by_numbers(
    target: &MappedPageTarget,
    found: Option<PageWriterTargetState>,
) -> impl Iterator<Item = ReportText> {
    let said = target.object_lookup.as_ref().filter(|_| found == Some(PageWriterTargetState::CurrentMapped));
    let said = said.and_then(|lookup| {
        let numbers = message!(
            "view.page_waits.page.numbers",
            object = MessageValue::Digits(target.header.object_id.as_deref()?.into()),
            index = MessageValue::Digits(target.header.index_id.as_deref()?.into())
        );
        Some([numbers, how_to_find_the_name(lookup)])
    });
    said.into_iter().flatten().map(ReportText::from)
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
        PageWaitResolution::ReadOnce => key!("view.page_waits.page.unknown"),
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

fn investigation_message(investigation: Investigation) -> Message {
    let key = match investigation {
        Investigation::Content { advice, .. } => return advice,
        Investigation::Unresolved => key!("view.page_waits.investigation.unresolved"),
        Investigation::Storage => key!("view.page_waits.investigation.io"),
        Investigation::MemoryLeaf(_) => key!("view.page_waits.investigation.leaf_position"),
        Investigation::NextWait => key!("view.page_waits.unexplained.action"),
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
    };
    Message::catalog(key, &[])
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.page_waits.invalid_capture"))
}

#[cfg(test)]
mod tests;
