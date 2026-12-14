//! Explanations reference original task counters without treating current request context as allocation ownership.
use culprit_model::i18n::ReportText;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use std::collections::BTreeSet;

use culprit_model::{
    Error, NativeActivityIdentity, Result, SourceOutcome, SourceState,
    dialect::GrammarProfile,
    locate_error,
    plan::{ActivityClient, DefinitionPayload},
    t,
};
use culprit_protocol::{CollectionStop, NativeReadContext};

use super::{MAX_TASK_SPACE_OBSERVATIONS, TaskRequestContext, TaskSpaceObservation};
use crate::request_work::participant::{RequestObservation, RequestParticipant};
use culprit_protocol::derived_diagnosis::explanation::IncidentExplanation;

pub use culprit_mssql_portable::reports::task_space::{
    TaskAllocationActivity, TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceReport,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.task_space.title"));

pub trait TaskSpaceRequest: RequestObservation {
    fn client(&self) -> Option<&ActivityClient>;
}

impl<N: culprit_protocol::activity::NativeSessionDetails, L: culprit_protocol::activity::ActivityLock> TaskSpaceRequest
    for culprit_protocol::activity::RequestPoint<N, L>
{
    fn client(&self) -> Option<&ActivityClient> {
        self.client.as_ref()
    }
}

/// Capture clocks include the checks on either side of the allocation reading.
/// The native coverage name identifies this dataset even when there are no rows.
pub fn explain_capture<R: TaskSpaceRequest>(
    observations: &[&TaskSpaceObservation<R>],
    source: &SourceOutcome,
    context: &NativeReadContext,
    engine: culprit_model::engine_access::EngineAccess,
) -> Result<TaskSpaceReport> {
    engine.require_owner(crate::ID)?;
    let database = context.target.database().ok_or_else(invalid)?;
    let bounds =
        culprit_model::ObservationBounds::new(&context.observed_from, &context.observed_until).ok_or_else(invalid)?;
    if context.target.engine() != crate::ID
        || !context.is_valid()
        || source.source.as_str() != crate::sources::TASK_SPACE.name
        || observations.iter().any(|row| !row.within_bounds(&bounds) || !row.fits_database_capture(&database.database))
    {
        return Err(locate_error!(invalid()));
    }
    explain(observations, Some(source), engine.grammar())
}

pub fn explain<R: TaskSpaceRequest>(
    observations: &[&TaskSpaceObservation<R>],
    source: Option<&SourceOutcome>,
    grammar: &GrammarProfile,
) -> Result<TaskSpaceReport> {
    if observations.len() > MAX_TASK_SPACE_OBSERVATIONS
        || !culprit_model::coverage::consistent_source(source, observations.iter().map(|row| row.source.as_str()))
    {
        return Err(locate_error!(invalid()));
    }
    let refused = refused_sessions(observations.iter().filter_map(|row| row.request.as_ref()))?;
    let mut keys = BTreeSet::new();
    let entries = observations
        .iter()
        .map(|row| {
            if !row.is_valid() {
                return Err(locate_error!(invalid()));
            }
            let key = row.key()?;
            if !keys.insert(key.clone()) {
                return Err(locate_error!(invalid()));
            }
            let activity = allocation_activity(row);
            Ok(TaskSpaceExplanation {
                observation_key: key,
                task: row.task.clone(),
                activity,
                current_request: qualified(row, &refused, grammar),
                title: ReportText::from(message!(
                    "view.task_space.entry.title",
                    session = row.task.session_id.as_str(),
                    request = row.task.request_id.as_str(),
                    task = row.task.execution_context_id.as_str()
                )),
                explanation: Message::paragraph(vec![
                    activity_summary(activity),
                    message!("view.task_space.entry.summary"),
                    context(row.request_context()),
                ])
                .into(),
                investigation: investigation(activity),
                verify: ReportText::from(message!("view.task_space.verify")),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    let mut limitations = vec![
        ReportText::from(message!("view.task_space.limit.counters")),
        ReportText::from(message!("view.task_space.limit.context")),
        ReportText::from(message!("view.task_space.limit.non_atomic")),
    ];
    if observations.iter().any(|row| counters(row).into_iter().any(Option::is_none)) {
        limitations.push(ReportText::from(message!("view.task_space.limit.incomplete_counters")));
    }
    match source.map(|source| source.state) {
        None => limitations.push(ReportText::from(message!("view.task_space.limit.source_unknown"))),
        Some(SourceState::Partial) => {
            limitations.push(ReportText::from(message!("view.task_space.limit.source_partial")))
        }
        Some(SourceState::Unavailable | SourceState::NotApplicable) => {
            limitations.push(ReportText::from(message!("view.task_space.limit.source_unavailable")))
        }
        Some(SourceState::Collected | SourceState::Empty) => {}
    }
    Ok(TaskSpaceReport {
        source_state: source.map(|source| source.state),
        source_reason: source.and_then(SourceOutcome::report_reason),
        title: REPORT_TITLE.display(),
        summary: if observations.is_empty() {
            ReportText::from(message!("view.task_space.summary.empty"))
        } else {
            ReportText::from(message!(
                "view.task_space.summary.observed",
                n = observations.len(),
                count = MessageValue::Count(observations.len() as f64)
            ))
        },
        limitations,
        entries,
    })
}

impl<R: TaskSpaceRequest> TaskSpaceObservation<R> {
    /// Use the statement from the full-population interpreter. A task row alone
    /// cannot authorize joined SQL or overrule a refused peer session.
    pub(crate) fn reported_task<'a>(
        &self,
        report: &'a TaskSpaceReport,
    ) -> Result<(&'a TaskSpaceExplanation, Option<RequestParticipant<'_, R>>)> {
        let key = self.key()?;
        let entry = report
            .entries
            .iter()
            .find(|entry| entry.observation_key == key && entry.task == self.task)
            .ok_or_else(|| locate_error!(invalid()))?;
        let Some(checked) = &entry.current_request else {
            return Ok((entry, None));
        };
        let request = self
            .request
            .as_ref()
            .filter(|request| request.key() == &checked.request)
            .ok_or_else(|| locate_error!(invalid()))?;
        Ok((entry, Some(RequestParticipant::Statement { request, sql: checked.statement.clone() })))
    }

    pub fn retained_incident(&self, report: TaskSpaceReport) -> Result<IncidentExplanation<RequestParticipant<'_, R>>> {
        let (entry, request) = self.reported_task(&report)?;
        let mut answer = IncidentExplanation::words(&entry.explanation, &entry.investigation, &entry.verify);
        answer.add_limits(report.limitations);
        answer.candidates.extend(request);
        Ok(answer)
    }
}

/// A refused login generation withdraws that session's context from every row in the same read.
pub(crate) fn refused_sessions<'a, R: TaskSpaceRequest + 'a>(
    requests: impl Iterator<Item = &'a R>,
) -> Result<BTreeSet<NativeActivityIdentity>> {
    let mut refused = BTreeSet::new();
    for request in requests {
        if !request.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        if !request.has_established_session() {
            refused.insert(request.key().session.clone());
        }
    }
    Ok(refused)
}

pub(crate) fn checked_request<'a, R: TaskSpaceRequest>(
    row: &'a TaskSpaceObservation<R>,
    refused: &BTreeSet<NativeActivityIdentity>,
) -> Option<&'a R> {
    if row.request_context() != TaskRequestContext::CheckedAtBounds {
        return None;
    }
    let request = row.request.as_ref()?;
    if !request.has_established_session() || refused.contains(&request.key().session) {
        return None;
    }
    Some(request)
}

fn qualified<R: TaskSpaceRequest>(
    row: &TaskSpaceObservation<R>,
    refused: &BTreeSet<NativeActivityIdentity>,
    grammar: &GrammarProfile,
) -> Option<TaskSpaceCurrentRequest> {
    let request = checked_request(row, refused)?;
    let statement = match request.statement() {
        payload @ DefinitionPayload::Available { .. } => {
            // The native TaskSpace contract is SQL Server's guarded task/request projection. Both original
            // and checked locators must agree before this available statement can become shared context.
            let original = request.statement_identity()?;
            if row.statement_identity.as_ref() != Some(original) {
                return None;
            }
            payload.clone_redacted_for_grammar(grammar)
        }
        unavailable @ DefinitionPayload::Unavailable { .. } => unavailable.clone(),
    };
    Some(TaskSpaceCurrentRequest {
        request: request.key().clone(),
        observed_from: row.before_check.as_ref()?.observed_at.clone(),
        observed_until: row.after_check.as_ref()?.observed_at.clone(),
        statement,
        client: request.client().cloned(),
    })
}

fn allocation_activity<R>(row: &TaskSpaceObservation<R>) -> TaskAllocationActivity {
    let positive = |counts: [&Option<String>; 2]| {
        counts.into_iter().flatten().any(|value| value.parse::<u64>().is_ok_and(|value| value > 0))
    };
    let user = positive([&row.user_allocated_pages, &row.user_deallocated_pages]);
    let internal = positive([&row.internal_allocated_pages, &row.internal_deallocated_pages]);
    match (user, internal) {
        (true, true) => TaskAllocationActivity::Mixed,
        (true, false) => TaskAllocationActivity::UserObjects,
        (false, true) => TaskAllocationActivity::InternalObjects,
        (false, false) if counters(row).into_iter().all(Option::is_some) => TaskAllocationActivity::NoRecordedActivity,
        (false, false) => TaskAllocationActivity::Unknown,
    }
}

fn counters<R>(row: &TaskSpaceObservation<R>) -> [&Option<String>; 4] {
    [
        &row.user_allocated_pages,
        &row.user_deallocated_pages,
        &row.internal_allocated_pages,
        &row.internal_deallocated_pages,
    ]
}

fn activity_summary(activity: TaskAllocationActivity) -> Message {
    match activity {
        TaskAllocationActivity::UserObjects => message!("view.task_space.activity.user"),
        TaskAllocationActivity::InternalObjects => message!("view.task_space.activity.internal"),
        TaskAllocationActivity::Mixed => message!("view.task_space.activity.mixed"),
        TaskAllocationActivity::NoRecordedActivity => message!("view.task_space.activity.zero"),
        TaskAllocationActivity::Unknown => message!("view.task_space.activity.unknown"),
    }
}

fn investigation(activity: TaskAllocationActivity) -> ReportText {
    match activity {
        TaskAllocationActivity::UserObjects => ReportText::from(message!("view.task_space.investigate.user")),
        TaskAllocationActivity::InternalObjects => ReportText::from(message!("view.task_space.investigate.internal")),
        TaskAllocationActivity::Mixed => ReportText::from(message!("view.task_space.investigate.mixed")),
        TaskAllocationActivity::NoRecordedActivity => ReportText::from(message!("view.task_space.investigate.zero")),
        TaskAllocationActivity::Unknown => ReportText::from(message!("view.task_space.investigate.unknown")),
    }
}

fn context(state: TaskRequestContext) -> Message {
    match state {
        TaskRequestContext::NativeJoinOnly => message!("view.task_space.context.join_only"),
        TaskRequestContext::CheckedAtBounds => message!("view.task_space.context.checked"),
        TaskRequestContext::Changed => message!("view.task_space.context.changed"),
        TaskRequestContext::Missing => message!("view.task_space.context.missing"),
        TaskRequestContext::Unverified => message!("view.task_space.context.unverified"),
    }
}

fn invalid() -> Error {
    Error::invalid(t!("collection.invalid_source"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_model::SourceId;
    use culprit_mssql_portable::reports::task_space::TaskSpaceIdentity;

    fn row() -> crate::request_work::task_space::NativeTaskSpace {
        TaskSpaceObservation {
            source: "native-task-space".into(),
            observed_at: "2026-11-13T10:00:00.2Z".into(),
            task: TaskSpaceIdentity {
                session_id: "42".into(),
                request_id: "0".into(),
                execution_context_id: "1".into(),
            },
            native_database_id: "2".into(),
            bytes_per_page: 8192,
            user_allocated_pages: Some("10".into()),
            user_deallocated_pages: Some("0".into()),
            internal_allocated_pages: None,
            internal_deallocated_pages: Some("5".into()),
            request: None,
            before_check: None,
            after_check: None,
            statement_identity: None,
            plan_identity: None,
        }
    }

    #[test]
    fn classifies_allocation_activity_and_source_limitations() {
        let grammar = culprit_mssql_portable::PROFILE.grammar();
        let obs = row();
        let outcome = SourceOutcome {
            source: SourceId::parse("native-task-space").unwrap(),
            state: SourceState::Collected,
            reason: None,
        };
        let report = explain(&[&obs], Some(&outcome), grammar).unwrap();
        assert_eq!(report.entries[0].activity, TaskAllocationActivity::Mixed);
        assert!(report.limitations.iter().any(|text| text == &t!("view.task_space.limit.incomplete_counters")));

        let mut zero = row();
        zero.user_allocated_pages = Some("0".into());
        zero.internal_allocated_pages = Some("0".into());
        zero.internal_deallocated_pages = Some("0".into());
        let zero_report = explain(&[&zero], None, grammar).unwrap();
        assert_eq!(zero_report.entries[0].activity, TaskAllocationActivity::NoRecordedActivity);
        assert!(zero_report.limitations.iter().any(|text| text == &t!("view.task_space.limit.source_unknown")));
    }
}
