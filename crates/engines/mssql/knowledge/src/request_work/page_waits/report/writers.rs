//! Pure wording and qualification helpers for SQL Server page-writer reports.
use culprit_model::{ActivityKey, Error, SourceOutcome, SourceState, format, t};

use super::super::{
    PageWaitRequestState,
    writers::{MssqlPageWriteAccess, PageWriteOperation, PageWriterRelation, PageWriterTargetState},
};
use super::insert_hotspot::EndOfLeafInsert;

pub struct WriterWords {
    pub title: String,
    pub explanation: String,
    pub investigation: String,
    pub verify: String,
}

pub fn invalid() -> Error {
    Error::invalid(t!("view.page_writers.invalid"))
}

pub fn title() -> String {
    t!("view.page_writers.title")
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

pub fn limitations(has_observation: bool, source: Option<&SourceOutcome>) -> Vec<String> {
    let mut limitations = vec![
        t!("view.page_writers.limit.roster"),
        t!("view.page_writers.limit.access"),
        t!("view.page_writers.limit.ownership"),
        t!("view.page_writers.limit.execution"),
        t!("view.page_writers.limit.current"),
    ];
    if !has_observation {
        limitations.push(t!("view.page_writers.limit.read"));
    }
    if source.is_none() {
        limitations.push(t!("view.page_writers.limit.source"));
    } else if source.is_some_and(|source| source.state == SourceState::Partial) {
        limitations.push(t!("view.page_writers.limit.partial"));
    }
    limitations
}

pub fn summary(target: Option<PageWriterTargetState>, writers: usize, candidates: usize) -> String {
    target.map_or_else(
        || t!("view.page_writers.summary.unavailable"),
        |state| {
            format!(
                "{} {}",
                target_state(state),
                t!(
                    "view.page_writers.summary.observed",
                    count = format::digits(writers.to_string()),
                    candidates = format::digits(candidates.to_string())
                )
            )
        },
    )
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
            (t!("view.page_writers.request.missing"), t!("view.page_writers.investigate.missing"))
        }
        PageWaitRequestState::Changed => {
            (t!("view.page_writers.request.changed"), t!("view.page_writers.investigate.missing"))
        }
        PageWaitRequestState::Unverified => {
            (t!("view.page_writers.request.unverified"), t!("view.page_writers.investigate.unavailable"))
        }
        PageWaitRequestState::SameStatement => match relation {
            PageWriterRelation::TargetObjectWrite => {
                (t!("view.page_writers.relation.target"), t!("view.page_writers.investigate.target"))
            }
            PageWriterRelation::ReadOnlyPlan => {
                (t!("view.page_writers.relation.read_only"), t!("view.page_writers.investigate.other"))
            }
            PageWriterRelation::OtherTarget => {
                (t!("view.page_writers.relation.other"), t!("view.page_writers.investigate.other"))
            }
            PageWriterRelation::Unsupported => {
                (t!("view.page_writers.relation.unsupported"), t!("view.page_writers.investigate.unavailable"))
            }
            PageWriterRelation::Unavailable => {
                (t!("view.page_writers.relation.unavailable"), t!("view.page_writers.investigate.unavailable"))
            }
        },
    };
    let mut details = vec![explanation];
    if is_maintenance {
        details.push(t!("view.page_writers.maintenance"));
    }
    let mut verify = t!("view.page_writers.verify");
    if let Some(hotspot) = hotspot {
        details.push(t!("view.page_writers.insert_hotspot.candidate"));
        if hotspot.leading_key_is_identity() {
            details.push(t!("view.page_writers.insert_hotspot.identity"));
        }
        match hotspot.sequential_key_setting() {
            Some(true) => details.push(t!("view.page_writers.insert_hotspot.pacing_on")),
            Some(false) => details.push(t!("view.page_writers.insert_hotspot.pacing_off")),
            None => {}
        }
        investigation = t!("view.page_writers.insert_hotspot.investigate");
        verify = t!("view.page_writers.insert_hotspot.verify");
    }
    WriterWords {
        title: t!(
            "view.page_writers.entry.title",
            session = key.session.id.as_str(),
            request = key.request.as_ref().map(|request| request.id.as_str()).unwrap_or_default()
        ),
        explanation: details.join(" "),
        investigation,
        verify,
    }
}

fn target_state(state: PageWriterTargetState) -> String {
    match state {
        PageWriterTargetState::CurrentMapped => t!("view.page_writers.target.current"),
        PageWriterTargetState::NoLongerObserved => t!("view.page_writers.target.gone"),
        PageWriterTargetState::ChangedTarget => t!("view.page_writers.target.changed"),
        PageWriterTargetState::Unavailable => t!("view.page_writers.target.unavailable"),
    }
}
