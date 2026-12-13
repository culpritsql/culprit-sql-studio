//! Reported task holders are point relationships, independently of planned writers and measured contribution.
use culprit_model::i18n::ReportText;
use culprit_model::{ActivityKey, Error, NativeIdentity, SourceOutcome, SourceState, plan::DefinitionPayload, t};
use culprit_model::{i18n::Message, message};
use culprit_protocol::DiagnosticEvidenceRef;
use serde::{Deserialize, Serialize};
use ts_rs::TS;

pub fn invalid() -> Error {
    Error::invalid(t!("view.page_holders.invalid"))
}

use super::super::{
    PageWaitRelation, PageWaitRequestState,
    holders::{
        MssqlPageTaskHolderPoint, MssqlPageTaskIdentity, PageTaskHolderObservation, PageTaskHolderRelation,
        PageTaskHolderTargetCheck,
    },
    writers::PageWriterTargetState,
};
use crate::request_work::participant::RequestObservation;

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct PageTaskHolderReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub original_page: DiagnosticEvidenceRef,
    pub focus_key: String,
    pub target_state: Option<PageWriterTargetState>,
    pub final_target: Option<Box<PageTaskHolderTargetCheck>>,
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<PageTaskHolderExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
pub enum PageTaskHolderBound {
    Before,
    After,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug)]
#[ts(export)]
pub struct PageTaskHolderExplanation {
    pub bound: PageTaskHolderBound,
    pub observed_at: String,
    pub request_state: PageWaitRequestState,
    pub wait_state: PageWaitRelation,
    pub relation: PageTaskHolderRelation,
    pub task: Option<MssqlPageTaskIdentity>,
    pub request: Option<ActivityKey>,
    pub statement_identity: Option<NativeIdentity>,
    pub statement: Option<DefinitionPayload>,
    pub title: ReportText,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}

pub fn render_report<Request: RequestObservation>(
    original_page: DiagnosticEvidenceRef,
    focus_key: String,
    observation: Option<&PageTaskHolderObservation<Request>>,
    source: Option<&SourceOutcome>,
) -> PageTaskHolderReport {
    let mut limitations = vec![
        ReportText::from(message!("view.page_holders.limit.point")),
        ReportText::from(message!("view.page_holders.limit.contribution")),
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
        vec![render(PageTaskHolderBound::Before, &row.before), render(PageTaskHolderBound::After, &row.after)]
    });
    PageTaskHolderReport {
        source_state: source.map(|source| {
            if observation.is_none() && matches!(source.state, SourceState::Collected | SourceState::Empty) {
                SourceState::Partial
            } else {
                source.state
            }
        }),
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
    if row.target_state != PageWriterTargetState::CurrentMapped {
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
) -> PageTaskHolderExplanation {
    let (explanation, investigation) = if point.request != PageWaitRequestState::SameStatement {
        (message!("view.page_holders.request.changed"), message!("view.page_holders.investigate.changed"))
    } else if point.wait != PageWaitRelation::OriginalObserved {
        (message!("view.page_holders.wait.changed"), message!("view.page_holders.investigate.changed"))
    } else {
        relation(point.holder.relation)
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
