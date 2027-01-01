//! A writer's plan describes object access. Only the independently observed
//! holder of the original task at the same mapped target can establish a role.
use super::super::{
    MappedPageTarget, MssqlPageTaskWait, PageWaitObservation, PageWaitObservedWait, PageWaitRelation,
    PageWaitRequestState,
    busy_page::PageContent,
    focus::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
    holders::{PageTaskHolderObservation, PageTaskHolderRelation},
    writers::{PageWaitWriterObservation, PageWriterTargetState},
};
use super::{holders, kind_message, object_detail, writers};
use crate::{diagnostic_signal::TaskPoint, page_wait_blocking::participation};
use culprit_check_kit::own_signals::{SeenInPoll, Unexplained};
use culprit_model::{
    Engine, Result, SourceOutcome,
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role, DerivedWaitBasis},
    i18n::{Message, MessageValue, ReportText},
    locate_error, message,
    wait_resources::{ObservedWaitResource, WaitResourceKind},
};
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;
use culprit_protocol::{
    DiagnosticEvidenceRef, DiagnosticLifecycle, NativeReadContext,
    activity::{ActivityFrameEvidence, ActivityLock, NativeSessionDetails, RequestPoint, RequestSession, RequestWork},
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{
            DerivedParticipant, DerivedStatementProof, DerivedStatementSupport, DerivedWaitBlocker, DerivedWaitEdge,
            DerivedWaitResource,
        },
        responsibility::StatementEvidence,
    },
};
use serde::Serialize;

/// A retained waiting request explains the sampled page. It does not by itself establish an owner. `poll` is the one that
/// saw the wait, with everybody else who waited for the same page.
pub fn waiter<N: NativeSessionDetails, L: ActivityLock, Source>(
    report: super::PageWaitReport,
    rows: &[&PageWaitObservation<RequestPoint<N, L>>],
    key: &str,
    poll: Option<&ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>>,
) -> IncidentExplanation {
    let row = rows.iter().find(|row| row.key().is_ok_and(|own| own == key));
    let mut explanation = report
        .entries
        .iter()
        .find(|entry| entry.observation_key == key)
        .map(|entry| {
            IncidentExplanation::words(
                DerivedClaimKind::Observed,
                &entry.explanation,
                &entry.investigation,
                &entry.verify,
            )
        })
        .unwrap_or_default();
    explanation.victim_summary = row.and_then(|row| match &row.task_wait {
        Some(task) => waited(task),
        None => request_waited(&row.request.key.session.id, row.observed_wait()),
    });
    let cleanup = row.zip(poll).and_then(|(row, poll)| {
        let waits = |other: &&&RequestPoint<N, L>| {
            other.request_wait().is_some_and(|wait| wait.identified_resources.contains(&row.resource))
        };
        let waiting = poll.index().by_key().values().filter(waits);
        row.content()?.cleanup(waiting.map(|other| other.code.as_ref()))
    });
    cleanup.into_iter().for_each(|sentence| explanation.claim(DerivedClaimKind::Observed, sentence));
    explanation.add_limits(report.limitations);
    explanation
}

pub fn explain_recorded_waiter<'a, Source>(
    source: &'a Source,
    observations: &[&'a Source::Row],
    outcome: &SourceOutcome,
    key: &str,
    poll: Option<&'a ActivityFrameEvidence<'a, crate::facts::snapshot::RequestIn<Source::Row>, Source>>,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<IncidentExplanation>
where
    Source: crate::facts::snapshot::OwnSource
        + culprit_protocol::activity::ActivityFrameSource<crate::facts::snapshot::RequestIn<Source::Row>>,
    Source::Record: From<crate::facts::snapshot::RequestIn<Source::Row>>,
    crate::facts::snapshot::RequestIn<Source::Row>: Clone + PartialEq,
{
    use crate::facts::{MssqlFact, snapshot::SnapshotSample as _};
    let rows = observations
        .iter()
        .map(|&row| match row.native_fact() {
            Some(MssqlFact::PageWait(page)) => Ok(page.as_ref()),
            _ => Err(locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error())),
        })
        .collect::<Result<Vec<_>>>()?;
    let activity = if let Some(frame) = poll {
        let lookup = super::activity::PageWaitActivityEvidence::from_frame(source, frame).admit(&rows)?;
        engine.require_owner(frame.source().target_partition().0.engine())?;
        Some(super::activity::PageActivity { lookup, frame, grammar: engine.grammar() })
    } else {
        None
    };
    let report = super::explain_observations(&rows, Some(outcome), activity)?;
    Ok(waiter(report, &rows, key, poll))
}

pub fn recorded_writers<Source: crate::facts::snapshot::OwnSource>(
    source: &Source,
    point: &Source::Row,
    outcome: &SourceOutcome,
    owner: Engine,
    receipt: &DiagnosticEvidenceRef,
) -> Result<IncidentExplanation>
where
    crate::facts::snapshot::RequestIn<Source::Row>: Serialize,
    PageWaitWriterFocus<crate::facts::snapshot::RequestIn<Source::Row>>: Serialize,
{
    let integrity = || locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error());
    let (context, followup) = super::super::focus::recorded_followup(source, Some(point)).map_err(|_| integrity())?;
    let super::super::focus::PageFollowup::Writers { focus, observation: Some(point) } = followup else {
        return Err(integrity());
    };
    writers(focus, &context, point, outcome, owner, receipt)
}

pub fn recorded_holders<Source: crate::facts::snapshot::OwnSource>(
    source: &Source,
    point: &Source::Row,
    outcome: &SourceOutcome,
    receipt: &DiagnosticEvidenceRef,
) -> Result<IncidentExplanation>
where
    crate::facts::snapshot::RequestIn<Source::Row>: Serialize,
    PageTaskHolderFocus<crate::facts::snapshot::RequestIn<Source::Row>>: Serialize,
{
    let integrity = || locate_error!(culprit_model::error_detail::DeliveryProblem::Integrity.error());
    let (context, followup) = super::super::focus::recorded_followup(source, Some(point)).map_err(|_| integrity())?;
    let super::super::focus::PageFollowup::Holders { focus, observation: Some(point) } = followup else {
        return Err(integrity());
    };
    holders(focus, &context, point, outcome, receipt)
}

/// Only the activity poll has seen this wait. It names who waited for what, and never a cause. Without the row of the
/// request, the page alone still says what it is for.
pub fn unexplained<N: NativeSessionDetails, L: ActivityLock, Source>(
    seen: Option<SeenInPoll<'_, N, L, Source>>,
    resource: &ObservedWaitResource,
    case: Unexplained<'_>,
) -> Result<IncidentExplanation> {
    let content = PageContent::by_number(&resource.native.id);
    let mut victim_summary = None;
    let mut details = vec![];
    let mut unknown = vec![case.cause()];
    if let Some(SeenInPoll { frame, request: waiter }) = seen {
        super::render_blocking(&participation(frame, &waiter.key, false)?, &mut details);
        if waiter.work() == RequestWork::Unnamed {
            unknown.push(message!("view.page_waits.no_statement"));
        }
        victim_summary = waiter.request_wait().and_then(|wait| {
            let wait = PageWaitObservedWait {
                native_type: wait.native_type.as_deref(),
                elapsed_ms: wait.elapsed_ms,
                resource,
            };
            request_waited(&waiter.key.session.id, wait)
        });
    }
    details.extend(content.map(|content| content.explain()));
    Ok(IncidentExplanation {
        victim_summary,
        claims: observed(details),
        limitations: unknown,
        ..what_to_do(content, resource)
    })
}

/// The number of a page can say what to change before anybody knows who had it. A page that comes from storage waits for
/// the storage, whatever it is for.
fn what_to_do(content: Option<PageContent<'_>>, resource: &ObservedWaitResource) -> IncidentExplanation {
    let content = content.filter(|_| resource.kind == WaitResourceKind::MemoryPage);
    let advice = content.and_then(|content| content.advice());
    IncidentExplanation {
        verify: advice.is_some().then(|| message!("view.page_waits.page.verify")),
        action: advice.or_else(|| Some(message!("view.page_waits.unexplained.action"))),
        ..IncidentExplanation::default()
    }
}

/// Which session waited, for how long and for which page. `None` if the server measured no time.
fn request_waited(session: &str, wait: PageWaitObservedWait<'_>) -> Option<Message> {
    let (native, elapsed) = wait.native_type.zip(wait.elapsed_ms)?;
    Some(message!(
        "view.page_waits.unexplained.wait",
        kind = MessageValue::keyword(match wait.resource.kind {
            WaitResourceKind::MemoryPage => "memory",
            _ => "storage",
        }),
        session = session,
        time = MessageValue::Duration(elapsed.get() as f64),
        page = MessageValue::name(&wait.resource.native.id),
        wait = native
    ))
}

/// One sentence after the other, all of them read from the server.
fn observed(details: Vec<Message>) -> Vec<(DerivedClaimKind, Message)> {
    (!details.is_empty()).then(|| (DerivedClaimKind::Observed, Message::paragraph(details))).into_iter().collect()
}

impl TaskPoint<'_> {
    /// The tasks' own read has seen this wait, and nobody could tell who holds the page.
    pub(crate) fn unanswered(&self, Unexplained { issue, .. }: Unexplained<'_>) -> IncidentExplanation {
        // No poll shows this wait, so none can tell that it is over.
        let mut unknown = vec![Unexplained { issue, lifecycle: DiagnosticLifecycle::Active }.cause()];
        if let Some(DiagnosticAnalysisIssue::Refused { refusal }) = issue {
            unknown.push(refusal.message());
        }
        if issue.is_some_and(DiagnosticAnalysisIssue::lacks_permission) {
            unknown.extend(self.missing_right());
        }
        let content = PageContent::by_number(&self.task.resource.native.id);
        IncidentExplanation {
            victim_summary: waited(self.task),
            claims: observed(content.map(|content| content.explain()).into_iter().collect()),
            limitations: unknown,
            ..what_to_do(content, &self.task.resource)
        }
    }
}

/// Which task waited, for how long and for which page.
fn waited(task: &MssqlPageTaskWait) -> Option<Message> {
    Some(message!(
        "view.page_tasks.unexplained.wait",
        session = task.session_id.to_string(),
        time = MessageValue::Duration(task.wait_duration_ms?.get() as f64),
        page = MessageValue::name(&task.resource.native.id),
        wait = task.wait_type.as_str()
    ))
}

/// That a plan writes to the object of the page makes its statement a candidate. Who had the page isn't known from it.
pub fn writers<N: RequestSession, L: ActivityLock>(
    focus: &PageWaitWriterFocus<RequestPoint<N, L>>,
    context: &NativeReadContext,
    observation: &PageWaitWriterObservation<RequestPoint<N, L>>,
    source: &SourceOutcome,
    owner: Engine,
    receipt: &DiagnosticEvidenceRef,
) -> Result<IncidentExplanation>
where
    PageWaitWriterFocus<RequestPoint<N, L>>: Serialize,
{
    let report = writers::explain_writers(focus, context, Some(observation), Some(source), owner)?;
    // The admitted original roster bounds and orders both the report and the native candidates.
    if report.entries.len() != observation.candidates.len() {
        return Err(locate_error!(super::invalid()));
    }
    let mut advice = PageAdvice::new(&report.summary, Some(mapped(&report.original_target)));
    let mut incident = IncidentExplanation::default();
    for (entry, native) in report.entries.into_iter().zip(&observation.candidates) {
        let writes = entry.relation == PageWriterRelation::TargetObjectWrite;
        advice.include(writes, DerivedClaimKind::Supports, entry.explanation, entry.investigation, entry.verify);
        // Without a text, the report has refused the request.
        if entry.sql.is_none() {
            continue;
        }
        let request = native
            .request
            .as_ref()
            .filter(|request| {
                native.parent == entry.parent
                    && request.key == entry.request
                    && request.statement_identity.as_ref() == Some(&entry.statement)
            })
            .ok_or_else(|| locate_error!(super::invalid()))?;
        let seen = |role| {
            DerivedParticipant::from_activity(request, [role], &observation.observed_until, None, receipt.clone())
        };
        incident.participants.add(if writes {
            seen(Role::Contributor).supported(&DerivedStatementSupport::WritesBlockedObject)
        } else {
            seen(Role::Context)
        })?;
    }
    Ok(advice.finish(incident, report.limitations))
}

/// SQL Server names the task that has the page. A page is held only while a statement works on it, so the statement is
/// responsible as well, if both looks saw it in that request. After a single look the request can have moved on to it.
pub fn holders<N: RequestSession, L: ActivityLock>(
    focus: &PageTaskHolderFocus<RequestPoint<N, L>>,
    context: &NativeReadContext,
    observation: &PageTaskHolderObservation<RequestPoint<N, L>>,
    source: &SourceOutcome,
    receipt: &DiagnosticEvidenceRef,
) -> Result<IncidentExplanation>
where
    PageTaskHolderFocus<RequestPoint<N, L>>: Serialize,
{
    let report = holders::explain_task_holders(focus, context, Some(observation), Some(source))?;
    let is_this_page = report.target_state.is_some_and(PageWriterTargetState::is_still_the_page);
    let is_named = |entry: &holders::PageTaskHolderExplanation| {
        entry.request_state == PageWaitRequestState::SameStatement
            && entry.wait_state == PageWaitRelation::OriginalObserved
            && entry.relation == PageTaskHolderRelation::QualifiedRequest
    };
    let is_settled = is_this_page && report.entries.iter().all(is_named) && names_one_statement(observation);
    let page = match (&focus.target, &observation.page) {
        (Some(target), _) => Some(mapped(target)),
        (None, Some(page)) => super::read_once(page).map(Message::paragraph),
        (None, None) => None,
    };
    let mut advice = PageAdvice::new(&report.summary, page);
    let mut incident = IncidentExplanation { victim_summary: waited(&focus.task), ..IncidentExplanation::default() };
    let origin = &focus.participant;
    let waits = [Role::Affected];
    let at = &origin.original_observed_at;
    let waiter = DerivedParticipant::from_activity(&origin.original, waits, at, None, origin.parent.clone());
    let waiter = incident.participants.add(waiter)?;
    for entry in report.entries {
        let named = is_named(&entry);
        advice.include(named, DerivedClaimKind::Observed, entry.explanation, entry.investigation, entry.verify);
        let (point, task) = match entry.bound {
            holders::PageTaskHolderBound::Before => {
                (&observation.before, observation.page.as_ref().and_then(|page| page.task_wait.as_ref()))
            }
            holders::PageTaskHolderBound::After => (&observation.after, observation.after_task.as_ref()),
        };
        let holds = named && is_this_page;
        let Some(request) = point.holder.request.as_deref() else {
            if holds {
                return Err(locate_error!(super::invalid()));
            }
            continue;
        };
        if request.key == origin.original.key {
            continue;
        }
        let role = if holds { Role::Holder } else { Role::Context };
        let mut seen = DerivedParticipant::from_activity(request, [role], &point.observed_at, None, receipt.clone());
        if is_settled {
            let own = seen.own_look();
            let held = task.map_or(own.clone(), |task| own.holding(task.resource.clone()));
            seen = seen.responsible(&held, &DerivedStatementProof::RunningTask, std::slice::from_ref(receipt))?;
        }
        let holder = incident.participants.add(seen)?;
        if let Some(task) = task.filter(|_| holds) {
            incident.participants.connect(page_wait(&waiter, holder, task, focus.target.as_deref(), receipt))?;
        }
    }
    // The other reads of this wait couldn't tell who had the page. This one can.
    let mut doubt = |text, then| incident.doubt(text, StatementEvidence::RunningTask, then);
    doubt(super::waiters_only(), None);
    doubt(super::writers::no_holder_read(), None);
    doubt(super::holders::contribution_unknown(), Some(message!("view.page_holders.limit.share")));
    Ok(advice.finish(incident, report.limitations))
}

/// Whether both looks found the same statement of the same request.
fn names_one_statement<N, L>(observation: &PageTaskHolderObservation<RequestPoint<N, L>>) -> bool {
    let [before, after] = [&observation.before, &observation.after].map(|point| point.holder.request.as_ref());
    before.zip(after).is_some_and(|(before, after)| {
        before.key == after.key
            && before.statement_identity.is_some()
            && before.statement_identity == after.statement_identity
    })
}

fn page_wait(
    waiter: &str,
    holder: String,
    task: &MssqlPageTaskWait,
    target: Option<&MappedPageTarget>,
    receipt: &DiagnosticEvidenceRef,
) -> DerivedWaitEdge {
    let object = target.and_then(|target| target.object.as_ref());
    DerivedWaitEdge {
        waiter: waiter.into(),
        blocker: DerivedWaitBlocker::Participant { id: holder },
        observed_at: task.observed_at.clone(),
        wait_type: Some(task.wait_type.clone()),
        mode: None,
        held_mode: None,
        resource: Some(DerivedWaitResource::Identified { resource: task.resource.clone() }),
        object: object.map(|object| format!("{}.{}", object.schema, object.name)),
        object_kind: None,
        being_changed: None,
        index: object.and_then(|object| object.index_name.clone()),
        elapsed_ms: task.wait_duration_ms,
        basis: DerivedWaitBasis::EngineReported,
        evidence: vec![receipt.clone()],
    }
}

/// Preserve all explanations. Once a target writer or qualified task is known,
/// show only investigations and verification steps for that stronger evidence.
struct PageAdvice {
    claims: Vec<(DerivedClaimKind, Message)>,
    actions: Vec<Message>,
    verifications: Vec<Message>,
    has_qualified: bool,
}

/// What the page belongs to.
fn mapped(target: &MappedPageTarget) -> Message {
    let kind = Message::catalog(kind_message(target.kind), &[]);
    match &target.object {
        Some(object) => Message::paragraph(vec![kind, object_detail(object)]),
        None => kind,
    }
}

impl PageAdvice {
    fn new(summary: &ReportText, page: Option<Message>) -> Self {
        let claims = [Some(summary.message()), page].into_iter().flatten();
        Self {
            claims: claims.map(|said| (DerivedClaimKind::Observed, said)).collect(),
            actions: Vec::new(),
            verifications: Vec::new(),
            has_qualified: false,
        }
    }

    fn include(
        &mut self,
        qualified: bool,
        kind: DerivedClaimKind,
        explanation: ReportText,
        action: ReportText,
        verify: ReportText,
    ) {
        self.claims.push((kind, explanation.into_message()));
        if qualified && !self.has_qualified {
            self.actions.clear();
            self.verifications.clear();
            self.has_qualified = true;
        }
        if qualified || !self.has_qualified {
            Self::append(&mut self.actions, action);
            Self::append(&mut self.verifications, verify);
        }
    }

    fn append(lines: &mut Vec<Message>, line: ReportText) {
        let message = line.into_message();
        if !lines.contains(&message) {
            lines.push(message);
        }
    }

    fn finish(self, mut incident: IncidentExplanation, limits: Vec<ReportText>) -> IncidentExplanation {
        self.claims.into_iter().for_each(|(kind, said)| incident.claim(kind, said));
        incident.action = (!self.actions.is_empty()).then(|| Message::sequence(self.actions, "\n\n"));
        incident.verify = (!self.verifications.is_empty()).then(|| Message::sequence(self.verifications, "\n\n"));
        incident.add_limits(limits);
        incident
    }
}
