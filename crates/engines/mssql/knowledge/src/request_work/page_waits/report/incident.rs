//! A writer's plan describes object access. Only the independently observed
//! holder of the original task at the same mapped target can establish a role.
use super::super::{
    MappedPageTarget, MssqlPageTaskWait, PageWaitAddress, PageWaitRelation, PageWaitRequestState, PageWaitTargetKind,
    focus::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
    holders::{PageTaskHolderObservation, PageTaskHolderRelation},
    space_page,
    writers::{PageWaitWriterObservation, PageWriterTargetState},
};
use super::{holders, kind_message, object_detail, writers};
use crate::{
    diagnostic_signal::{MssqlDiagnosticSignal, TaskPoint},
    page_wait_blocking::participation,
    request_work::participant::RequestParticipant,
};
use culprit_model::{
    Engine, Result, SourceOutcome,
    derived_diagnosis::DerivedCausalRoleKind,
    i18n::{Message, MessageValue, ReportText},
    locate_error, message,
    wait_resources::WaitResourceKind,
};
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;
use culprit_protocol::{
    DiagnosticLifecycle, NativeReadContext,
    activity::{ActivityFrameEvidence, ActivityLock, NativeSessionDetails, RequestPoint, RequestSession, RequestWork},
    collector_fleet::DiagnosticAnalysisIssue,
    derived_diagnosis::explanation::IncidentExplanation,
};
use serde::Serialize;

type PageIncident<'a, N, L> = IncidentExplanation<RequestParticipant<'a, RequestPoint<N, L>>>;

/// A retained waiting request explains the sampled page. It does not by itself establish an owner.
pub fn waiter<Q>(report: super::PageWaitReport, key: &str) -> IncidentExplanation<Q> {
    let mut explanation = report
        .entries
        .iter()
        .find(|entry| entry.observation_key == key)
        .map(|entry| IncidentExplanation::words(&entry.explanation, &entry.investigation, &entry.verify))
        .unwrap_or_default();
    explanation.add_limits(report.limitations);
    explanation
}

/// Only the activity poll has seen this wait. It names who waited for what, and never a cause.
pub fn unexplained<Q, N: NativeSessionDetails, L: ActivityLock, Source>(
    frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    waiter: &RequestPoint<N, L>,
    signal: &MssqlDiagnosticSignal,
    lifecycle: DiagnosticLifecycle,
    issue: Option<&DiagnosticAnalysisIssue>,
) -> Result<IncidentExplanation<Q>> {
    let MssqlDiagnosticSignal::PageWait { resource, .. } = signal else { return Ok(IncidentExplanation::default()) };
    let blocking = participation(frame, &waiter.key, false)?;
    let mut details = vec![];
    super::render_blocking(&blocking, &mut details);
    if waiter.work() == RequestWork::Unnamed {
        details.push(message!("view.page_waits.no_statement"));
    }
    details.extend(space_page_words(&resource.native.id));
    details.push(message!("view.page_waits.unexplained.cause", end = wait_end(issue, lifecycle)));
    let wait = waiter.request_wait();
    let measured = wait.and_then(|wait| wait.native_type.as_deref().zip(wait.elapsed_ms));
    let victim_summary = measured.map(|(native, elapsed)| {
        message!(
            "view.page_waits.unexplained.wait",
            kind = MessageValue::keyword(match resource.kind {
                WaitResourceKind::MemoryPage => "memory",
                _ => "storage",
            }),
            session = waiter.key.session.id.as_str(),
            time = MessageValue::Duration(elapsed.get() as f64),
            page = MessageValue::name(&resource.native.id),
            wait = native
        )
    });
    Ok(IncidentExplanation {
        victim_summary,
        mechanism: Some(Message::paragraph(details)),
        action: Some(message!("view.page_waits.unexplained.action")),
        ..IncidentExplanation::default()
    })
}

/// What the page is, if its number alone tells it.
fn space_page_words(native: &str) -> Option<Message> {
    let page = PageWaitAddress::parse_sql_server_resource(native)?.page_id;
    let kind = match space_page(page)? {
        PageWaitTargetKind::Pfs => "pfs",
        PageWaitTargetKind::Gam => "gam",
        PageWaitTargetKind::Sgam => "sgam",
        _ => return None,
    };
    Some(message!("view.page_waits.unexplained.space", kind = MessageValue::keyword(kind)))
}

/// Whether the cause can still become known, for the sentence that says it is unknown.
pub(in crate::request_work) fn wait_end(
    issue: Option<&DiagnosticAnalysisIssue>,
    lifecycle: DiagnosticLifecycle,
) -> MessageValue {
    MessageValue::keyword(match (issue, lifecycle) {
        (Some(DiagnosticAnalysisIssue::NativeContextGone), _) => "unseen",
        (_, DiagnosticLifecycle::Resolved) => "seen",
        _ => "open",
    })
}

impl TaskPoint<'_> {
    /// The tasks' own read has seen this wait, and nobody could tell who holds the page.
    pub fn unanswered<Q>(&self, issue: Option<&DiagnosticAnalysisIssue>) -> IncidentExplanation<Q> {
        let gone = matches!(issue, Some(DiagnosticAnalysisIssue::NativeContextGone));
        let end = MessageValue::keyword(if gone { "unseen" } else { "open" });
        let mut details: Vec<_> = space_page_words(&self.task.resource.native.id).into_iter().collect();
        details.push(message!("view.page_waits.unexplained.cause", end = end));
        if let Some(DiagnosticAnalysisIssue::Refused { refusal }) = issue {
            details.push(refusal.message());
        }
        details.extend(self.missing_right(issue));
        IncidentExplanation {
            victim_summary: waited(self.task),
            mechanism: Some(Message::paragraph(details)),
            action: Some(message!("view.page_waits.unexplained.action")),
            ..IncidentExplanation::default()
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

pub fn writers<'a, N: RequestSession, L: ActivityLock>(
    focus: &PageWaitWriterFocus<RequestPoint<N, L>>,
    context: &NativeReadContext,
    observation: &'a PageWaitWriterObservation<RequestPoint<N, L>>,
    source: &SourceOutcome,
    owner: Engine,
) -> Result<PageIncident<'a, N, L>>
where
    PageWaitWriterFocus<RequestPoint<N, L>>: Serialize,
{
    let report = writers::explain_writers(focus, context, Some(observation), Some(source), owner)?;
    // The admitted original roster bounds and orders both the report and the native candidates.
    if report.entries.len() != observation.candidates.len() {
        return Err(locate_error!(super::invalid()));
    }
    let mut advice = PageAdvice::new(&report.summary, &report.original_target);
    let mut incident = IncidentExplanation::default();
    for (entry, native) in report.entries.into_iter().zip(&observation.candidates) {
        advice.include(
            entry.relation == PageWriterRelation::TargetObjectWrite,
            entry.explanation,
            entry.investigation,
            entry.verify,
        );
        if let Some(sql) = entry.sql {
            let request = native
                .request
                .as_ref()
                .filter(|request| {
                    native.parent == entry.parent
                        && request.key == entry.request
                        && request.statement_identity.as_ref() == Some(&entry.statement)
                })
                .ok_or_else(|| locate_error!(super::invalid()))?;
            incident.candidates.push(RequestParticipant::Statement { request, sql });
        }
    }
    Ok(advice.finish(incident, report.limitations))
}

pub fn holders<'a, N: RequestSession, L: ActivityLock>(
    focus: &PageTaskHolderFocus<RequestPoint<N, L>>,
    context: &NativeReadContext,
    observation: &'a PageTaskHolderObservation<RequestPoint<N, L>>,
    source: &SourceOutcome,
) -> Result<PageIncident<'a, N, L>>
where
    PageTaskHolderFocus<RequestPoint<N, L>>: Serialize,
{
    let report = holders::explain_task_holders(focus, context, Some(observation), Some(source))?;
    let mut advice = PageAdvice::new(&report.summary, &focus.target);
    let mut incident = IncidentExplanation { victim_summary: waited(&focus.task), ..IncidentExplanation::default() };
    for entry in report.entries {
        let qualified = entry.request_state == PageWaitRequestState::SameStatement
            && entry.wait_state == PageWaitRelation::OriginalObserved
            && entry.relation == PageTaskHolderRelation::QualifiedRequest;
        advice.include(qualified, entry.explanation, entry.investigation, entry.verify);
        let point = match entry.bound {
            holders::PageTaskHolderBound::Before => &observation.before,
            holders::PageTaskHolderBound::After => &observation.after,
        };
        let request = point.holder.request.as_deref().filter(|r| Some(&r.key) == entry.request.as_ref());
        if qualified && report.target_state == Some(PageWriterTargetState::CurrentMapped) {
            incident.culprits.push(RequestParticipant::Actor {
                request: request.ok_or_else(|| locate_error!(super::invalid()))?,
                role: DerivedCausalRoleKind::NativeReportedTaskHolder,
            });
        }
        if let (Some(_), Some(statement), Some(sql)) = (entry.request, entry.statement_identity, entry.statement) {
            let request = request
                .filter(|r| r.statement_identity.as_ref() == Some(&statement))
                .ok_or_else(|| locate_error!(super::invalid()))?;
            incident.candidates.push(RequestParticipant::Statement { request, sql });
        }
    }
    Ok(advice.finish(incident, report.limitations))
}

/// Preserve all explanations. Once a target writer or qualified task is known,
/// show only investigations and verification steps for that stronger evidence.
struct PageAdvice {
    mechanisms: Vec<Message>,
    actions: Vec<Message>,
    verifications: Vec<Message>,
    has_qualified: bool,
}

impl PageAdvice {
    fn new(summary: &ReportText, target: &MappedPageTarget) -> Self {
        let kind = Message::catalog(kind_message(target.kind), &[]);
        let detail = match &target.object {
            Some(object) => Message::paragraph(vec![kind, object_detail(object)]),
            None => kind,
        };
        Self {
            mechanisms: vec![summary.message(), detail],
            actions: Vec::new(),
            verifications: Vec::new(),
            has_qualified: false,
        }
    }

    fn include(&mut self, qualified: bool, explanation: ReportText, action: ReportText, verify: ReportText) {
        Self::append(&mut self.mechanisms, explanation);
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

    fn finish<Q>(self, mut incident: IncidentExplanation<Q>, limits: Vec<ReportText>) -> IncidentExplanation<Q> {
        incident.mechanism = Some(Message::sequence(self.mechanisms, "\n\n"));
        incident.action = (!self.actions.is_empty()).then(|| Message::sequence(self.actions, "\n\n"));
        incident.verify = (!self.verifications.is_empty()).then(|| Message::sequence(self.verifications, "\n\n"));
        incident.add_limits(limits);
        incident
    }
}
