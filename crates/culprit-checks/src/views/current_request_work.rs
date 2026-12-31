//! One original request and its native measurements. No later statement may supply missing SQL.
use super::focused_request::Status;
use culprit_check_kit::request_work::{ExplainRequestWork, RequestWorkGuidance};
use culprit_model::{
    Error, Result,
    derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role},
    locate_error, t,
};
use culprit_model::{i18n::ReportText, message, plan::DefinitionPayload};
use culprit_protocol::activity::{ActivityRequestFocus, NativeSessionDetails, RequestPoint};
use culprit_protocol::derived_diagnosis::{explanation::IncidentExplanation, participants::DerivedParticipant};
use culprit_protocol::{
    NativeReadContext,
    reports::current_request_work_report::CurrentRequestWorkEntry,
    request_work::{RequestWorkEvidence, RequestWorkPoint},
};
use culprit_protocol::{
    reports::current_request_work_report::CurrentRequestWorkReport, request_work::FocusedRequestRead,
};

pub fn entry(
    context: &NativeReadContext,
    work: &(impl RequestWorkEvidence + ExplainRequestWork),
    observation_key: &str,
) -> Result<CurrentRequestWorkEntry> {
    let point = RequestWorkPoint::for_database(context, work)
        .ok_or_else(|| locate_error!(Error::invalid(t!("view.current_request_work.invalid"))))?;
    let details = work.explain_request_work();
    let title =
        details.title.unwrap_or_else(|| t!("view.current_request_work.entry.title", session = &point.actor.session.id));
    Ok(CurrentRequestWorkEntry {
        observation_key: observation_key.to_owned(),
        observed_at: point.observed_at.to_owned(),
        actor: point.actor.clone(),
        database: point.database.to_owned(),
        scope: point.scope,
        statement_identity: point.statement_identity.clone(),
        statement: point.statement.clone(),
        title,
        explanation: details.explanation,
        metrics: details.metrics,
        investigation: details.investigation,
        verify: details.verify,
    })
}

/// Keep the engine's membership verdict distinct from the ability to reopen its recorded row.
pub fn report(
    read: FocusedRequestRead<CurrentRequestWorkEntry>,
    read_complete: bool,
    guidance: RequestWorkGuidance,
) -> culprit_model::Result<CurrentRequestWorkReport> {
    let source = read.reported_source(read_complete)?;
    let summary = match Status::from(read.outcome) {
        Status::Missing => t!("view.current_request_work.summary.missing"),
        Status::Changed => t!("view.current_request_work.summary.changed"),
        Status::Unavailable => t!("view.current_request_work.summary.unavailable"),
        Status::NotObserved => guidance.not_observed.render(),
        _ if read.observations.is_empty() => t!("view.current_request_work.summary.read_gap"),
        Status::Matched => t!("view.current_request_work.summary.matched"),
        Status::Unverified => t!("view.current_request_work.summary.unverified"),
        Status::Independent => t!("view.current_request_work.summary.independent"),
    };
    let limitations = limitations(&read, read_complete, guidance);
    Ok(CurrentRequestWorkReport {
        source: read.coverage.source,
        context: read.context,
        source_state: source.state,
        source_reason: source.report_reason(),
        read_complete,
        native_rows: read.coverage.records,
        observed_rows: read.observations.len() as u32,
        binding: read.outcome.binding,
        membership: read.outcome.membership,
        title: t!("view.current_request_work.title"),
        summary,
        limitations,
        entries: read.observations,
    })
}

/// `asked` is the request as the poll saw it that led to this read. The read has the statement, which no poll asks for.
pub fn incident<N: NativeSessionDetails, L>(
    report: CurrentRequestWorkReport,
    key: &str,
    asked: Option<&ActivityRequestFocus<RequestPoint<N, L>>>,
) -> Result<IncidentExplanation> {
    let entry = report.entries.iter().find(|entry| entry.observation_key == key);
    let words = |entry: &CurrentRequestWorkEntry| {
        IncidentExplanation::words(DerivedClaimKind::Observed, &entry.explanation, &entry.investigation, &entry.verify)
    };
    let mut explanation = entry.map(words).unwrap_or_default();
    if let Some((entry, focus)) = entry.zip(asked) {
        let (role, at, receipt) = ([Role::Affected], &focus.original_observed_at, focus.parent.clone());
        let mut request = DerivedParticipant::from_activity(&focus.original, role, at, None, receipt);
        request.add_missing_text(&entry.statement);
        explanation.participants.add(request)?;
    }
    explanation.add_limits(report.limitations);
    Ok(explanation)
}

fn limitations(
    read: &FocusedRequestRead<CurrentRequestWorkEntry>,
    read_complete: bool,
    guidance: RequestWorkGuidance,
) -> Vec<ReportText> {
    let mut limitations = vec![ReportText::from(message!("view.current_request_work.limit.point"))];
    limitations.extend(guidance.measurements);
    limitations.push(ReportText::from(message!("view.current_request_work.limit.disappearance")));
    limitations.extend(guidance.scope);
    if !read.context.has_qualified_local_owner() {
        limitations.push(ReportText::from(message!("view.current_request_work.limit.current_scope")));
    }
    if !read_complete {
        limitations.push(ReportText::from(message!("view.current_request_work.limit.read")));
    }
    if !read.coverage.complete_scope {
        limitations.push(ReportText::from(message!("view.current_request_work.limit.sampled")));
    }
    limitations.extend(guidance.counters);
    if read.observations.iter().any(|row| matches!(row.statement, DefinitionPayload::Unavailable { .. })) {
        limitations.push(ReportText::from(message!("view.current_request_work.limit.statement")));
    }
    limitations.extend(guidance.stages);
    limitations
}

#[cfg(test)]
mod tests;
