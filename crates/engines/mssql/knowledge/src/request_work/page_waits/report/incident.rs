//! A writer's plan describes object access. Only the independently observed
//! holder of the original task at the same mapped target can establish a role.
use super::super::{
    MappedPageTarget, PageWaitRelation, PageWaitRequestState,
    focus::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
    holders::{PageTaskHolderObservation, PageTaskHolderRelation},
    writers::{PageWaitWriterObservation, PageWriterTargetState},
};
use super::{holders, kind_message, object_detail, writers};
use crate::request_work::participant::RequestParticipant;
use culprit_model::{
    ResolvedEngine, Result, SourceOutcome,
    derived_diagnosis::DerivedCausalRoleKind,
    i18n::{Message, ReportText},
    locate_error,
};
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;
use culprit_protocol::{
    NativeReadContext,
    activity::{ActivityLock, RequestPoint, RequestSession},
    derived_diagnosis::explanation::IncidentExplanation,
};
use serde::Serialize;

type PageIncident<'a, N, L> = IncidentExplanation<RequestParticipant<'a, RequestPoint<N, L>>>;

/// A retained waiting request explains the sampled page. It does not by itself establish an owner.
pub fn waiter<Q, N: culprit_protocol::activity::NativeSessionDetails, L: ActivityLock>(
    observations: &[&super::PageWaitObservation<RequestPoint<N, L>>],
    source: &SourceOutcome,
    key: &str,
) -> Result<IncidentExplanation<Q>> {
    let report = super::explain_observations::<_, _, ()>(observations, Some(source), None)?;
    let mut explanation = report
        .entries
        .iter()
        .find(|entry| entry.observation_key == key)
        .map(|entry| IncidentExplanation::words(&entry.explanation, &entry.investigation, &entry.verify))
        .unwrap_or_default();
    explanation.add_limits(report.limitations);
    Ok(explanation)
}

pub fn writers<'a, N: RequestSession, L: ActivityLock>(
    focus: &PageWaitWriterFocus<RequestPoint<N, L>>,
    context: &NativeReadContext,
    observation: &'a PageWaitWriterObservation<RequestPoint<N, L>>,
    source: &SourceOutcome,
    owner: ResolvedEngine,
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
    let mut incident = IncidentExplanation::default();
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
