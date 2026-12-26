//! Explanations reference original task counters without treating current request context as allocation ownership.
use culprit_model::{
    i18n::{Message, ReportText},
    message,
};
use std::cmp::Reverse;
use std::collections::BTreeSet;

use culprit_model::{
    Counter, Error, NativeActivityIdentity, Result, SourceOutcome, SourceState,
    dialect::GrammarProfile,
    locate_error,
    plan::{ActivityClient, DefinitionPayload},
    t,
};
use culprit_protocol::{CollectionStop, NativeReadContext};

use super::{MAX_TASK_SPACE_OBSERVATIONS, TaskRequestContext, TaskSpaceObservation};
use crate::request_work::participant::RequestObservation;
use culprit_model::derived_diagnosis::{DerivedClaimKind, DerivedParticipantRole as Role};
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{ActivityLock, NativeSessionDetails, RequestPoint},
    derived_diagnosis::{
        explanation::IncidentExplanation,
        participants::{DerivedHolding, DerivedParticipant, DerivedStatementSupport},
    },
};

use culprit_mssql_portable::PROFILE;
pub use culprit_mssql_portable::reports::task_space::{
    TaskAllocationActivity, TaskSpaceCurrentRequest, TaskSpaceExplanation, TaskSpaceReport,
};

pub const REPORT_TITLE: culprit_check_kit::sections::SectionTitle =
    culprit_check_kit::sections::SectionTitle::new(culprit_model::catalog_key!("view.task_space.title"));

pub trait TaskSpaceRequest: RequestObservation {
    fn client(&self) -> Option<&ActivityClient>;
}

impl<N: NativeSessionDetails, L: ActivityLock> TaskSpaceRequest for RequestPoint<N, L> {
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
) -> Result<TaskSpaceReport> {
    let capture = super::RequestCapture::new(context).ok_or_else(invalid)?;
    if source.source.as_str() != crate::sources::TASK_SPACE.name
        || observations.iter().any(|row| !row.matches_capture(&capture))
    {
        return Err(locate_error!(invalid()));
    }
    explain(observations, Some(source), PROFILE.grammar())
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
    let mut rows = observations.to_vec();
    rows.sort_by_key(|row| Reverse(allocated_pages(row)));
    let entries = rows
        .into_iter()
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
    if observations.iter().any(|row| counters(row).iter().any(Option::is_none)) {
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
                count = observations.len()
            ))
        },
        limitations,
        entries,
    })
}

impl<R: TaskSpaceRequest> TaskSpaceObservation<R> {
    /// Use the statement from the full-population interpreter. A task row alone
    /// cannot authorize joined SQL or overrule a refused peer session.
    fn reported_task<'a>(&self, report: &'a TaskSpaceReport) -> Result<(&'a TaskSpaceExplanation, Option<&R>)> {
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
        Ok((entry, Some(request)))
    }
}

impl<N: NativeSessionDetails, L: ActivityLock> TaskSpaceObservation<RequestPoint<N, L>> {
    pub fn retained_incident(
        &self,
        report: TaskSpaceReport,
        receipt: &DiagnosticEvidenceRef,
    ) -> Result<IncidentExplanation> {
        let (entry, _) = self.reported_task(&report)?;
        let mut answer = IncidentExplanation::words(
            DerivedClaimKind::Observed,
            &entry.explanation,
            &entry.investigation,
            &entry.verify,
        );
        if let Some(task) = self.participant(&report, receipt)? {
            answer.participants.add(task)?;
        }
        answer.add_limits(report.limitations);
        Ok(answer)
    }

    /// The request behind the task, if the read could check it. It contributed only if its task took pages at all.
    pub(crate) fn participant(
        &self,
        report: &TaskSpaceReport,
        receipt: &DiagnosticEvidenceRef,
    ) -> Result<Option<DerivedParticipant>> {
        let (entry, request) = self.reported_task(report)?;
        Ok(request.map(|request| {
            let seen =
                |role| DerivedParticipant::from_activity(request, [role], &self.observed_at, None, receipt.clone());
            match entry.activity {
                TaskAllocationActivity::UserObjects
                | TaskAllocationActivity::InternalObjects
                | TaskAllocationActivity::Mixed => seen(Role::Contributor)
                    .holding(DerivedHolding::NotMeasured)
                    .supported(&DerivedStatementSupport::HeldScarceResource),
                TaskAllocationActivity::NoRecordedActivity | TaskAllocationActivity::Unknown => seen(Role::Context),
            }
        }))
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
        client: request.client().map(ActivityClient::shown),
    })
}

/// Only to put the task that allocated most first. How much of it is still in use isn't known.
fn allocated_pages<R>(row: &TaskSpaceObservation<R>) -> Option<u64> {
    let counts = [row.user_allocated_pages, row.internal_allocated_pages].into_iter().flatten().map(Counter::get);
    counts.reduce(u64::saturating_add)
}

fn allocation_activity<R>(row: &TaskSpaceObservation<R>) -> TaskAllocationActivity {
    let positive = |counts: [Option<Counter>; 2]| counts.into_iter().flatten().any(|count| count.get() > 0);
    let user = positive([row.user_allocated_pages, row.user_deallocated_pages]);
    let internal = positive([row.internal_allocated_pages, row.internal_deallocated_pages]);
    match (user, internal) {
        (true, true) => TaskAllocationActivity::Mixed,
        (true, false) => TaskAllocationActivity::UserObjects,
        (false, true) => TaskAllocationActivity::InternalObjects,
        (false, false) if counters(row).iter().all(Option::is_some) => TaskAllocationActivity::NoRecordedActivity,
        (false, false) => TaskAllocationActivity::Unknown,
    }
}

fn counters<R>(row: &TaskSpaceObservation<R>) -> [Option<Counter>; 4] {
    [row.user_allocated_pages, row.user_deallocated_pages, row.internal_allocated_pages, row.internal_deallocated_pages]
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
mod tests;
