//! Reported task holders are point relationships, independently of planned writers and measured contribution.
use super::super::focus::holders::PageTaskHolderFocus;
use culprit_model::i18n::ReportText;
use culprit_model::{Error, SourceOutcome, SourceState, t};
use culprit_model::{Result, locate_error};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use culprit_protocol::DiagnosticEvidenceRef;
use culprit_protocol::{
    NativeReadContext,
    activity::{ActivityLock, RequestPoint, RequestSession},
};

fn invalid() -> Error {
    Error::invalid(t!("view.page_holders.invalid"))
}

use super::super::{
    MssqlPageTaskWait, PageWaitRelation, PageWaitRequestState,
    holders::{MssqlPageTaskHolderPoint, PageTaskHolderObservation, PageTaskHolderRelation},
    writers::PageWriterTargetState,
};
use crate::request_work::participant::RequestObservation;

pub type PageTaskHolderReport = culprit_mssql_portable::reports::page_holders::PageTaskHolderReport<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::NativeReadContext,
>;

pub use culprit_mssql_portable::reports::page_holders::{PageTaskHolderBound, PageTaskHolderExplanation};

pub fn explain_task_holders<N: RequestSession, L: ActivityLock>(
    focus: &PageTaskHolderFocus<RequestPoint<N, L>>,
    context: &NativeReadContext,
    observation: Option<&PageTaskHolderObservation<RequestPoint<N, L>>>,
    source: Option<&SourceOutcome>,
) -> Result<PageTaskHolderReport>
where
    PageTaskHolderFocus<RequestPoint<N, L>>: serde::Serialize,
{
    if !focus.is_valid()
        || !super::accepts_follow_up(&focus.participant, &focus.page, context, source, observation.is_some())
        || observation.is_some_and(|row| !focus.accepts_observation(context, row))
    {
        return Err(locate_error!(invalid()));
    }
    let mut report = render_report(focus.page.clone(), focus.key()?, observation, source);
    let target = focus.target.as_deref();
    report
        .limitations
        .extend(target.into_iter().flat_map(|target| super::known_by_numbers(target, report.target_state)));
    Ok(report)
}

pub(super) fn contribution_unknown() -> Message {
    message!("view.page_holders.limit.contribution")
}

fn render_report<Request: RequestObservation>(
    original_page: DiagnosticEvidenceRef,
    focus_key: String,
    observation: Option<&PageTaskHolderObservation<Request>>,
    source: Option<&SourceOutcome>,
) -> PageTaskHolderReport {
    let mut limitations = vec![
        ReportText::from(message!("view.page_holders.limit.point")),
        ReportText::from(contribution_unknown()),
        ReportText::from(message!("view.page_holders.limit.population")),
        ReportText::from(message!("view.page_holders.limit.task")),
    ];
    if observation.is_none() {
        limitations.push(ReportText::from(message!("view.page_holders.limit.read")));
    }
    if source.is_none() {
        limitations.push(ReportText::from(message!("view.page_holders.limit.source")));
    }
    if source.is_some_and(|source| source.state == SourceState::Partial) {
        limitations.push(ReportText::from(message!("view.page_holders.limit.partial")));
    }
    let entries = observation.map_or_else(Vec::new, |row| {
        let first = row.page.as_ref().and_then(|page| page.task_wait.as_ref());
        vec![
            render(PageTaskHolderBound::Before, &row.before, first),
            render(PageTaskHolderBound::After, &row.after, row.after_task.as_ref()),
        ]
    });
    PageTaskHolderReport {
        source_state: super::follow_up_state(observation.is_some(), source),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        original_page,
        focus_key,
        target_state: observation.map(|row| row.target_state),
        final_target: observation.and_then(|row| row.final_target.clone()),
        title: ReportText::from(message!("view.page_holders.title")),
        summary: observation
            .map_or_else(|| ReportText::from(message!("view.page_holders.summary.unavailable")), summary),
        limitations,
        entries,
    }
}

fn summary<Request: RequestObservation>(row: &PageTaskHolderObservation<Request>) -> ReportText {
    if !row.target_state.is_still_the_page() {
        return match row.target_state {
            PageWriterTargetState::NoLongerObserved => ReportText::from(message!("view.page_holders.summary.gone")),
            PageWriterTargetState::ChangedTarget => ReportText::from(message!("view.page_holders.summary.changed")),
            PageWriterTargetState::Unavailable if row.page.is_some() || row.after_task.is_some() => {
                ReportText::from(message!("view.page_holders.summary.mapping_unavailable"))
            }
            _ => ReportText::from(message!("view.page_holders.summary.unavailable")),
        };
    }
    match (&row.before.holder.request, &row.after.holder.request) {
        (Some(before), Some(after))
            if before.key() == after.key() && before.statement_identity() == after.statement_identity() =>
        {
            ReportText::from(message!("view.page_holders.summary.same"))
        }
        (Some(_), Some(_)) => ReportText::from(message!("view.page_holders.summary.different")),
        (Some(_), None) | (None, Some(_)) => ReportText::from(message!("view.page_holders.summary.one")),
        _ => ReportText::from(message!("view.page_holders.summary.unresolved")),
    }
}

fn render<Request: RequestObservation>(
    bound: PageTaskHolderBound,
    point: &MssqlPageTaskHolderPoint<Request>,
    waiting: Option<&MssqlPageTaskWait>,
) -> PageTaskHolderExplanation {
    let (explanation, investigation) = if point.request != PageWaitRequestState::SameStatement {
        (message!("view.page_holders.request.changed"), message!("view.page_holders.investigate.changed"))
    } else if point.wait != PageWaitRelation::OriginalObserved {
        (message!("view.page_holders.wait.changed"), message!("view.page_holders.investigate.changed"))
    } else {
        let (explanation, investigation) = relation(point.holder.relation);
        (measured(point, waiting).unwrap_or(explanation), investigation)
    };
    let explanation = if point.holder.request.as_ref().is_some_and(|request| !request.has_statement()) {
        Message::paragraph(vec![explanation, message!("view.page_holders.sql.unavailable")])
    } else {
        explanation
    };
    PageTaskHolderExplanation {
        bound,
        observed_at: point.observed_at.clone(),
        request_state: point.request,
        wait_state: point.wait,
        relation: point.holder.relation,
        task: point.holder.task.clone(),
        request: point.holder.request.as_ref().map(|request| request.key().clone()),
        statement_identity: point.holder.request.as_ref().and_then(|request| request.statement_identity().cloned()),
        statement: point.holder.request.as_ref().map(|request| request.statement().clone()),
        title: match bound {
            PageTaskHolderBound::Before => message!("view.page_holders.entry.before"),
            PageTaskHolderBound::After => message!("view.page_holders.entry.after"),
        }
        .into(),
        explanation: explanation.into(),
        investigation: investigation.into(),
        verify: message!("view.page_holders.verify").into(),
    }
}

/// Which session SQL Server named as the holder, and how long the task had waited by then.
fn measured<Request: RequestObservation>(
    point: &MssqlPageTaskHolderPoint<Request>,
    waiting: Option<&MssqlPageTaskWait>,
) -> Option<Message> {
    let holder =
        point.holder.request.as_ref().filter(|_| point.holder.relation == PageTaskHolderRelation::QualifiedRequest)?;
    let waiting = waiting?;
    Some(message!(
        "view.page_holders.relation.measured",
        session = waiting.session_id.to_string(),
        time = MessageValue::Duration(waiting.wait_duration_ms?.get() as f64),
        page = MessageValue::name(&waiting.resource.native.id),
        wait = waiting.wait_type.as_str(),
        holder = holder.key().session.id.as_str()
    ))
}

fn relation(relation: PageTaskHolderRelation) -> (Message, Message) {
    let explanation = match relation {
        PageTaskHolderRelation::QualifiedRequest => message!("view.page_holders.relation.request"),
        PageTaskHolderRelation::TaskOnly => message!("view.page_holders.relation.task"),
        PageTaskHolderRelation::NotReported => message!("view.page_holders.relation.not_reported"),
        PageTaskHolderRelation::Sentinel => message!("view.page_holders.relation.sentinel"),
        PageTaskHolderRelation::OtherDatabase => message!("view.page_holders.relation.other_database"),
        PageTaskHolderRelation::Changed => message!("view.page_holders.relation.changed"),
        PageTaskHolderRelation::Ambiguous => message!("view.page_holders.relation.ambiguous"),
        PageTaskHolderRelation::SelfReference => message!("view.page_holders.relation.self"),
        PageTaskHolderRelation::Unavailable => message!("view.page_holders.relation.unavailable"),
    };
    let investigation = match relation {
        PageTaskHolderRelation::QualifiedRequest => message!("view.page_holders.investigate.request"),
        PageTaskHolderRelation::Changed | PageTaskHolderRelation::SelfReference => {
            message!("view.page_holders.investigate.changed")
        }
        _ => message!("view.page_holders.investigate.unresolved"),
    };
    (explanation, investigation)
}
