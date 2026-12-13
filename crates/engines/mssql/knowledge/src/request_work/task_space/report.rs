//! Explanations reference original task counters without treating current request context as allocation ownership.
use culprit_model::i18n::ReportText;
use culprit_model::{
    i18n::{Message, MessageValue},
    message,
};
use std::collections::BTreeSet;

use culprit_model::{
    ActivityKey, Error, NativeActivityIdentity, Result, SourceOutcome, SourceState,
    dialect::GrammarProfile,
    locate_error,
    plan::{ActivityClient, DefinitionPayload},
    t,
};
use culprit_protocol::{CollectionStop, activity::ActivityFrameParticipant};
use serde::{Deserialize, Serialize};
use ts_rs::TS;

use super::{MAX_TASK_SPACE_OBSERVATIONS, TaskRequestContext, TaskSpaceIdentity, TaskSpaceObservation};
use crate::request_work::participant::RequestObservation;

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TaskSpaceReport {
    pub source_state: Option<SourceState>,
    pub source_reason: Option<String>,
    pub title: ReportText,
    pub summary: ReportText,
    pub limitations: Vec<ReportText>,
    pub entries: Vec<TaskSpaceExplanation>,
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TaskSpaceExplanation {
    pub observation_key: String,
    pub task: TaskSpaceIdentity,
    pub activity: TaskAllocationActivity,
    /// Qualified current request sampled between its native checks, never the allocating statement.
    #[serde(deserialize_with = "Option::deserialize")]
    pub current_request: Option<TaskSpaceCurrentRequest>,
    pub title: ReportText,
    pub explanation: ReportText,
    pub investigation: ReportText,
    pub verify: ReportText,
}

/// Current-at-capture request context. Its independent check interval does not date the task counters,
/// establish task continuity, identify the allocating statement or assign a module or temporary-space cause.
#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq)]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct TaskSpaceCurrentRequest {
    pub request: ActivityKey,
    pub observed_from: String,
    pub observed_until: String,
    pub statement: DefinitionPayload,
    #[serde(deserialize_with = "Option::deserialize")]
    pub client: Option<ActivityClient>,
}

/// Positive allocation or deallocation counters identify observed native object classes, not current footprint,
/// spilled operators or allocating statements. A single positive class never establishes the other class's absence.
#[derive(Serialize, Deserialize, TS, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[ts(export)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model)]
pub enum TaskAllocationActivity {
    UserObjects,
    InternalObjects,
    Mixed,
    /// Every native allocation/deallocation counter was measured as zero at this point, not throughout a period.
    NoRecordedActivity,
    /// No positive counter was recorded and at least one native counter was unavailable.
    Unknown,
}

pub trait TaskSpaceRequest: RequestObservation {
    fn has_session_generation_authority(&self) -> bool;
    fn client(&self) -> Option<&ActivityClient>;
}

impl TaskSpaceRequest for crate::activity::MssqlActivityPoint {
    fn has_session_generation_authority(&self) -> bool {
        ActivityFrameParticipant::has_session_generation_authority(self)
    }

    fn client(&self) -> Option<&ActivityClient> {
        self.client.as_ref()
    }
}

pub fn explain<R: TaskSpaceRequest>(
    observations: &[&TaskSpaceObservation<R>],
    source: Option<&SourceOutcome>,
    grammar: &GrammarProfile,
) -> Result<TaskSpaceReport> {
    let expected =
        source.map(|source| source.source.as_str()).or_else(|| observations.first().map(|row| row.source.as_str()));
    let inconsistent = source.is_some_and(|source| {
        if observations.is_empty() {
            source.state == SourceState::Collected
        } else {
            matches!(source.state, SourceState::Empty | SourceState::Unavailable | SourceState::NotApplicable)
        }
    });
    if observations.len() > MAX_TASK_SPACE_OBSERVATIONS || inconsistent {
        return Err(locate_error!(invalid()));
    }
    let refused = refused_sessions(observations.iter().filter_map(|row| row.request.as_ref()))?;
    let mut keys = BTreeSet::new();
    let entries = observations
        .iter()
        .map(|row| {
            if !row.is_valid() || expected != Some(row.source.as_str()) {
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
        source_reason: source.and_then(|source| source.reason_text().map(str::to_owned)),
        title: ReportText::from(message!("view.task_space.title")),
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

/// A refused login generation withdraws that session's context from every row in the same read.
pub(crate) fn refused_sessions<'a, R: TaskSpaceRequest + 'a>(
    requests: impl Iterator<Item = &'a R>,
) -> Result<BTreeSet<NativeActivityIdentity>> {
    let mut refused = BTreeSet::new();
    for request in requests {
        if !request.is_valid() {
            return Err(locate_error!(CollectionStop::InvalidPage.error()));
        }
        if !request.has_session_generation_authority() {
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
    if !request.has_session_generation_authority() || refused.contains(&request.key().session) {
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
