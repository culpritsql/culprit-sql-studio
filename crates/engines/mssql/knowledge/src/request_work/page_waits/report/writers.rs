//! SQL Server page writers are original candidates with native access proof. They do not prove latch ownership.
use super::super::focus::writers::PageWaitWriterFocus;
use culprit_model::{Result, locate_error};
use culprit_protocol::{
    NativeReadContext,
    activity::{ActivityLock, RequestPoint, RequestSession},
};

use super::super::writers::{PageWaitWriterCandidate, PageWaitWriterObservation, PageWaitWriterRequest};
use culprit_model::{NativeActivityIdentity, plan::ActivityClient};
use culprit_protocol::{
    activity::ActivityIndex,
    maintenance::{MaintenanceClassification, MaintenanceClassificationIssue},
};
use std::collections::BTreeSet;

use culprit_model::i18n::ReportText;
use culprit_model::{ActivityKey, Error, SourceOutcome, SourceState, t};
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};

use super::super::{
    PageWaitRequestState,
    writers::{PageWriteOperation, PageWriterTargetState},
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

struct ObservedWriter<'a, Row> {
    original: &'a PageWaitWriterRequest,
    current: &'a PageWaitWriterCandidate<Row>,
    request: Option<&'a Row>,
    request_state: PageWaitRequestState,
    relation: PageWriterRelation,
    maintenance: MaintenanceClassification,
}

impl<'a, N: RequestSession, L: ActivityLock> ObservedWriter<'a, RequestPoint<N, L>> {
    fn admit(
        original: &'a PageWaitWriterRequest,
        current: &'a PageWaitWriterCandidate<RequestPoint<N, L>>,
        engine: culprit_model::Engine,
        disqualified: &BTreeSet<NativeActivityIdentity>,
    ) -> Self {
        let request = current.request.as_ref().filter(|request| {
            request.has_session_generation_authority_for_profile(engine.spec())
                && !disqualified.contains(&request.key.session)
        });
        let request_state = if current.request.is_some() && request.is_none() {
            PageWaitRequestState::Unverified
        } else {
            current.request_state
        };
        let relation = if request_state == PageWaitRequestState::SameStatement {
            current.relation
        } else {
            PageWriterRelation::Unavailable
        };
        let maintenance = request.map_or(
            MaintenanceClassification::Unresolved { reason: MaintenanceClassificationIssue::NoCurrentRequest },
            MaintenanceClassification::from_activity,
        );
        Self { original, current, request, request_state, relation, maintenance }
    }

    fn has_insert_target(&self) -> bool {
        self.relation == PageWriterRelation::TargetObjectWrite
            && self.request.and_then(|request| request.command.as_deref()) == Some("INSERT")
            && !matches!(self.maintenance, MaintenanceClassification::Maintenance { .. })
            && self.current.binding.as_ref().is_some_and(|proof| {
                !proof.accesses.is_empty()
                    && proof.accesses.iter().all(|access| access.operation == PageWriteOperation::Insert)
            })
    }
}

pub fn explain_writers<N: RequestSession, L: ActivityLock>(
    focus: &PageWaitWriterFocus<RequestPoint<N, L>>,
    context: &NativeReadContext,
    observation: Option<&PageWaitWriterObservation<RequestPoint<N, L>>>,
    source: Option<&SourceOutcome>,
    owner: culprit_model::Engine,
) -> Result<PageWaitWriterReport>
where
    PageWaitWriterFocus<RequestPoint<N, L>>: serde::Serialize,
{
    if !focus.is_valid()
        || !super::accepts_follow_up(focus.waiter.participant(), &focus.page, context, source, observation.is_some())
        || observation.is_some_and(|row| !focus.accepts_observation(context, row))
    {
        return Err(locate_error!(invalid()));
    }
    let mut limitations = limitations(observation.is_some(), source);
    limitations.extend(super::known_by_numbers(&focus.target, observation.map(|row| row.target_state)));
    culprit_model::engine_access::EngineAccess::admitted(owner).require_owner(context.target.engine())?;
    let disqualified = ActivityIndex::with_authority(
        observation
            .into_iter()
            .flat_map(|row| row.candidates.iter().filter_map(|candidate| candidate.request.as_ref())),
        |row| row.has_session_generation_authority_for_profile(owner.spec()),
    )?
    .into_disqualified_sessions();
    let hotspot = observation.and_then(|row| EndOfLeafInsert::from_observation(row, source));
    let entries = observation
        .into_iter()
        .flat_map(|row| focus.candidates.iter().zip(&row.candidates))
        .map(|(original, current)| {
            let case = ObservedWriter::admit(original, current, owner, &disqualified);
            render(case, owner, hotspot)
        })
        .collect::<Vec<_>>();
    let summary = summary(observation.map(|row| row.target_state), &entries);
    Ok(PageWaitWriterReport {
        source_state: super::follow_up_state(observation.is_some(), source),
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        original_page: focus.page.clone(),
        original_target: focus.target.clone(),
        focus_key: focus.key()?,
        target_state: observation.map(|row| row.target_state),
        title: ReportText::from(message!("view.page_writers.title")),
        summary,
        limitations,
        entries,
    })
}

fn render<N: RequestSession, L: ActivityLock>(
    case: ObservedWriter<'_, RequestPoint<N, L>>,
    engine: culprit_model::Engine,
    hotspot: Option<EndOfLeafInsert>,
) -> PageWaitWriterExplanation {
    let hotspot = hotspot.filter(|_| case.has_insert_target());
    let ObservedWriter { original, current, request, request_state, relation, maintenance } = case;
    let WriterWords { title, explanation, investigation, verify } = entry_words(
        &original.key,
        request_state,
        relation,
        matches!(maintenance, MaintenanceClassification::Maintenance { .. }),
        hotspot,
    );
    PageWaitWriterExplanation {
        parent: original.parent.clone(),
        request: original.key.clone(),
        statement: original.statement_identity.clone(),
        request_state,
        relation,
        sql: request.map(|request| request.statement.clone_redacted_for_grammar(engine.grammar())),
        client: request.and_then(|request| request.client.as_ref()).map(ActivityClient::shown),
        plan_identity: request.and(current.plan_identity.as_ref()).cloned(),
        accesses: request.and(current.binding.as_ref()).map_or_else(Vec::new, |binding| binding.accesses.clone()),
        maintenance,
        title,
        explanation,
        investigation,
        verify,
    }
}

struct WriterWords {
    title: ReportText,
    explanation: ReportText,
    investigation: ReportText,
    verify: ReportText,
}

fn invalid() -> Error {
    Error::invalid(t!("view.page_writers.invalid"))
}

pub(super) fn no_holder_read() -> Message {
    message!("view.page_writers.limit.ownership")
}

fn limitations(has_observation: bool, source: Option<&SourceOutcome>) -> Vec<ReportText> {
    let mut limitations = vec![
        ReportText::from(message!("view.page_writers.limit.roster")),
        ReportText::from(message!("view.page_writers.limit.access")),
        ReportText::from(no_holder_read()),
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

fn summary(target: Option<PageWriterTargetState>, entries: &[PageWaitWriterExplanation]) -> ReportText {
    let of = |relation| entries.iter().filter(|entry| entry.relation == relation).count();
    let candidates = MessageValue::Digits(entries.len().to_string());
    let found = match of(PageWriterRelation::UnnamedTarget) {
        0 => message!(
            "view.page_writers.summary.observed",
            count = MessageValue::Digits(of(PageWriterRelation::TargetObjectWrite).to_string()),
            candidates = candidates
        ),
        unnamed => message!(
            "view.page_writers.summary.unnamed",
            count = MessageValue::Digits(unnamed.to_string()),
            candidates = candidates
        ),
    };
    target
        .map_or_else(
            || message!("view.page_writers.summary.unavailable"),
            |state| Message::paragraph(vec![target_state(state), found]),
        )
        .into()
}

fn entry_words(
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
            PageWriterRelation::UnnamedTarget => {
                (message!("view.page_writers.relation.unnamed"), message!("view.page_writers.investigate.unnamed"))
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
        PageWriterTargetState::NotCompared | PageWriterTargetState::Unavailable => {
            message!("view.page_writers.target.unavailable")
        }
    }
}
