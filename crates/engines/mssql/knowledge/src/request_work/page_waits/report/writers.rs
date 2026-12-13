//! Pure wording and qualification helpers for SQL Server page-writer reports.
use culprit_model::i18n::ReportText;
use culprit_model::{ActivityKey, Error, SourceOutcome, SourceState, t};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

use super::super::{
    PageWaitRequestState,
    writers::{MssqlPageWriteAccess, PageWriteOperation, PageWriterTargetState},
};
use super::insert_hotspot::EndOfLeafInsert;
use culprit_mssql_portable::reports::page_writers::PageWriterRelation;

pub type PageWaitWriterReport = culprit_mssql_portable::reports::page_writers::PageWaitWriterReport<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::NativeReadContext,
    culprit_protocol::maintenance::MaintenanceClassification,
>;
pub type PageWaitWriterExplanation = culprit_mssql_portable::reports::page_writers::PageWaitWriterExplanation<
    culprit_protocol::DiagnosticEvidenceRef,
    culprit_protocol::maintenance::MaintenanceClassification,
>;

pub struct WriterWords {
    pub title: ReportText,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.page_writers.invalid"))
}

pub fn title() -> ReportText {
    ReportText::from(message!("view.page_writers.title"))
}

pub fn source_state(has_observation: bool, source: Option<&SourceOutcome>) -> Option<SourceState> {
    source.map(|source| source.state).map(|state| {
        if !has_observation && matches!(state, SourceState::Collected | SourceState::Empty) {
            SourceState::Partial
        } else {
            state
        }
    })
}

pub fn has_insert_target(
    relation: PageWriterRelation,
    command: Option<&str>,
    is_maintenance: bool,
    accesses: Option<&[MssqlPageWriteAccess]>,
) -> bool {
    relation == PageWriterRelation::TargetObjectWrite
        && command == Some("INSERT")
        && !is_maintenance
        && accesses.is_some_and(|accesses| {
            !accesses.is_empty() && accesses.iter().all(|access| access.operation == PageWriteOperation::Insert)
        })
}

pub fn limitations(has_observation: bool, source: Option<&SourceOutcome>) -> Vec<ReportText> {
    let mut limitations = vec![
        ReportText::from(message!("view.page_writers.limit.roster")),
        ReportText::from(message!("view.page_writers.limit.access")),
        ReportText::from(message!("view.page_writers.limit.ownership")),
        ReportText::from(message!("view.page_writers.limit.execution")),
        ReportText::from(message!("view.page_writers.limit.current")),
    ];
    if !has_observation {
        limitations.push(ReportText::from(message!("view.page_writers.limit.read")));
    }
    if source.is_none() {
        limitations.push(ReportText::from(message!("view.page_writers.limit.source")));
    } else if source.is_some_and(|source| source.state == SourceState::Partial) {
        limitations.push(ReportText::from(message!("view.page_writers.limit.partial")));
    }
    limitations
}

pub fn summary(target: Option<PageWriterTargetState>, writers: usize, candidates: usize) -> ReportText {
    target
        .map_or_else(
            || message!("view.page_writers.summary.unavailable"),
            |state| {
                Message::paragraph(vec![
                    target_state(state),
                    message!(
                        "view.page_writers.summary.observed",
                        count = MessageValue::Digits(writers.to_string()),
                        candidates = MessageValue::Digits(candidates.to_string())
                    ),
                ])
            },
        )
        .into()
}

pub fn entry_words(
    key: &ActivityKey,
    request_state: PageWaitRequestState,
    relation: PageWriterRelation,
    is_maintenance: bool,
    hotspot: Option<EndOfLeafInsert>,
) -> WriterWords {
    let (explanation, mut investigation) = match request_state {
        PageWaitRequestState::Missing => {
            (message!("view.page_writers.request.missing"), message!("view.page_writers.investigate.missing"))
        }
        PageWaitRequestState::Changed => {
            (message!("view.page_writers.request.changed"), message!("view.page_writers.investigate.missing"))
        }
        PageWaitRequestState::Unverified => {
            (message!("view.page_writers.request.unverified"), message!("view.page_writers.investigate.unavailable"))
        }
        PageWaitRequestState::SameStatement => match relation {
            PageWriterRelation::TargetObjectWrite => {
                (message!("view.page_writers.relation.target"), message!("view.page_writers.investigate.target"))
            }
            PageWriterRelation::ReadOnlyPlan => {
                (message!("view.page_writers.relation.read_only"), message!("view.page_writers.investigate.other"))
            }
            PageWriterRelation::OtherTarget => {
                (message!("view.page_writers.relation.other"), message!("view.page_writers.investigate.other"))
            }
            PageWriterRelation::Unsupported => (
                message!("view.page_writers.relation.unsupported"),
                message!("view.page_writers.investigate.unavailable"),
            ),
            PageWriterRelation::Unavailable => (
                message!("view.page_writers.relation.unavailable"),
                message!("view.page_writers.investigate.unavailable"),
            ),
        },
    };
    let mut details = vec![explanation];
    if is_maintenance {
        details.push(message!("view.page_writers.maintenance"));
    }
    let mut verify = message!("view.page_writers.verify");
    if let Some(hotspot) = hotspot {
        details.push(message!("view.page_writers.insert_hotspot.candidate"));
        if hotspot.leading_key_is_identity() {
            details.push(message!("view.page_writers.insert_hotspot.identity"));
        }
        match hotspot.sequential_key_setting() {
            Some(true) => details.push(message!("view.page_writers.insert_hotspot.pacing_on")),
            Some(false) => details.push(message!("view.page_writers.insert_hotspot.pacing_off")),
            None => {}
        }
        investigation = message!("view.page_writers.insert_hotspot.investigate");
        verify = message!("view.page_writers.insert_hotspot.verify");
    }
    WriterWords {
        title: message!(
            "view.page_writers.entry.title",
            session = key.session.id.as_str(),
            request = key.request.as_ref().map(|request| request.id.as_str()).unwrap_or_default()
        )
        .into(),
        explanation: Message::paragraph(details).into(),
        investigation: investigation.into(),
        verify: verify.into(),
    }
}

fn target_state(state: PageWriterTargetState) -> Message {
    match state {
        PageWriterTargetState::CurrentMapped => message!("view.page_writers.target.current"),
        PageWriterTargetState::NoLongerObserved => message!("view.page_writers.target.gone"),
        PageWriterTargetState::ChangedTarget => message!("view.page_writers.target.changed"),
        PageWriterTargetState::Unavailable => message!("view.page_writers.target.unavailable"),
    }
}
