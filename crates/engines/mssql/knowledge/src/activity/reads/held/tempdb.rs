//! Explicit task tempdb allocation/deallocation counters shared by scans and collection. Native request IDs are
//! joined context, not a task incarnation or proof that the displayed statement allocated these pages.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-views/sys-dm-db-task-space-usage-transact-sql
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod sql;

use super::participants::{Check, RequestState};
use super::{
    ActivityContext, ActivityFrame, ActivityReader, ActivityRecord, NativeStatement, rows, visibility::refused,
};
use crate::request_work::task_space::{
    NativeTaskSpace as TaskSpaceObservation, NativeTaskSpaceSnapshot as TaskSpaceSnapshot, TaskRequestCheck,
    TaskRequestContext, TaskRequestState, TaskSpaceIdentity,
};
use crate::row::{
    NativeRow, RowError, boolean, decode_rows, integer, invalid_data, optional_count, optional_counter, optional_text,
};
use crate::session::{ReadError, SqlServerSession, stops_remaining_reads};
use crate::sql_parameter::SqlParameter;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::{ObservationBounds, Result, coverage::UnreadCount};
use culprit_protocol::{ActivityDetailStatus, CollectionStop, LocalResourceReadScope};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_NATIVE_ROWS: usize = 200;
const NATIVE_PAGE_BYTES: u32 = 8192;

pub struct TaskSpaceCapture {
    pub context: super::database_context::Context,
    pub snapshot: TaskSpaceSnapshot,
    pub unread_counts: Vec<UnreadCount>,
    pub limited: bool,
    /// SQL Server answered a login without the documented right, so other tasks may be missing.
    pub partly_visible: bool,
    pub context_complete: bool,
    pub context_error_code: Option<culprit_model::ErrorCode>,
}

#[derive(Clone, Copy)]
enum TaskSpaceProfile {
    Scan,
    Collection,
    Question,
}

struct RequestChecks {
    rows: BTreeMap<usize, Check>,
    error_code: Option<culprit_model::ErrorCode>,
}

impl<R: SqlServerSession> ActivityReader<R> {
    pub async fn capture_task_space(&mut self) -> Result<TaskSpaceCapture> {
        self.capture_task_space_for(TaskSpaceProfile::Scan, None).await
    }

    pub async fn capture_task_space_telemetry(&mut self) -> Result<TaskSpaceCapture> {
        self.capture_task_space_for(TaskSpaceProfile::Collection, None).await
    }

    pub async fn capture_task_space_question(&mut self, expected: &LocalResourceReadScope) -> Result<TaskSpaceCapture> {
        self.capture_task_space_for(TaskSpaceProfile::Question, Some(expected)).await
    }

    async fn capture_task_space_for(
        &mut self,
        profile: TaskSpaceProfile,
        expected: Option<&LocalResourceReadScope>,
    ) -> Result<TaskSpaceCapture> {
        if self.observed {
            return Err(invalid_data());
        }
        self.observed = true;
        let (initial, documented) = self.task_space_context(None).await?;
        // A regular read stays quiet without the documented right. One that was asked for lets SQL Server decide.
        if !documented && matches!(profile, TaskSpaceProfile::Collection) {
            return Err(hidden());
        }
        admit_profile(&initial, profile)?;
        if let Some(expected) = expected
            && !expected.matches_context(&initial.completed(&initial)?)
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        self.options.identity = super::IdentityDetail::for_native_edition(initial.activity.edition);
        if initial.activity.edition == crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE
            && !matches!(profile, TaskSpaceProfile::Question)
        {
            crate::row::require_primary(initial.activity.writable)?;
        }
        let limit = (self.options.budget.max_snapshot_rows as usize).min(MAX_NATIVE_ROWS);
        let native = self
            .io
            .query(
                &sql::observation(self.options.identity, initial.activity.request_page_server_read_capability),
                vec![SqlParameter::Integer((limit + 1) as i64)],
                limit + 1,
            )
            .await
            .map_err(ReadError::into_error)
            .map_err(refused)?;
        let context = ActivityContext::decode(
            native.first().ok_or_else(invalid_data)?,
            &self.host,
            self.port,
            self.options.identity,
        )?;
        if !initial.activity.same_source(&context)
            || ObservationBounds::new(&initial.activity.at, &context.at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let limited = native.len() > limit;
        let mut observations = Vec::new();
        let mut requests = BTreeMap::new();
        let mut identities = BTreeSet::new();
        let mut unread_counts = Vec::new();
        let tasks = decode_rows(native.iter().take(limit), &mut unread_counts, |row| {
            if context != ActivityContext::decode(row, &self.host, self.port, self.options.identity)? {
                return Err(CollectionStop::SourceChanged.error().into());
            }
            decode(row, &context)
        })?;
        for (task, request) in tasks.into_iter().flatten() {
            if !identities.insert(task.task.clone()) {
                return Err(invalid_data());
            }
            if let Some(request) = request {
                let key = request.facts.key.clone();
                if let Some(previous) = requests.get(&key) {
                    // Independently read parallel rows cannot silently select conflicting statement locators.
                    if !same_statement(previous, &request) {
                        return Err(CollectionStop::SourceChanged.error());
                    }
                } else {
                    requests.insert(key, request);
                }
            }
            observations.push(task);
        }
        // An empty part of the tasks can't mean that none of them uses tempdb.
        if !documented && observations.is_empty() {
            return Err(hidden());
        }
        let mut frame = ActivityFrame { context: context.clone(), records: requests.into_values().collect() };
        frame.validate()?;
        let indices = (0..frame.records.len()).collect::<Vec<_>>();
        let before = self.task_space_checks(&frame, &indices).await?;
        let selected = before
            .rows
            .iter()
            .filter(|(index, check)| check.request_state(&frame.records[**index]) == RequestState::SameStatement)
            .map(|(index, _)| frame.records[*index].facts.key.clone())
            .collect();
        let details = self
            .enrich_using_policy(
                &mut frame,
                &selected,
                false,
                self.options.budget.max_sql_bytes.min(16 * 1024),
                super::sql::QueryPolicy::SerialMetadata,
            )
            .await?;
        let after = self.task_space_checks(&frame, &indices).await?;
        attach_requests(&mut observations, frame, &before.rows, &after.rows)?;
        let (final_context, _) = self.task_space_context(Some(&initial)).await?;
        if !initial.same_source(&final_context)
            || ObservationBounds::new(&context.at, &final_context.activity.at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let detail_error = match details {
            ActivityDetailStatus::Unavailable { code } => Some(code),
            _ => None,
        };
        let context_error_code = before.error_code.or(after.error_code).or(detail_error);
        let context_complete = context_error_code.is_none()
            && observations.iter().all(|row| row.request_context() == TaskRequestContext::CheckedAtBounds);
        let snapshot = TaskSpaceSnapshot {
            source: crate::sources::TASK_SPACE.name.into(),
            observed_from: initial.activity.at.clone(),
            observed_until: final_context.activity.at.clone(),
            observations,
        };
        if !snapshot.is_valid() {
            return Err(invalid_data());
        }
        Ok(TaskSpaceCapture {
            context: initial,
            snapshot,
            unread_counts,
            limited,
            partly_visible: !documented,
            context_complete,
            context_error_code,
        })
    }

    async fn task_space_checks(&mut self, frame: &ActivityFrame, indices: &[usize]) -> Result<RequestChecks> {
        match self.request_participants(frame, indices).await {
            Ok(rows) => Ok(RequestChecks { rows, error_code: None }),
            Err(error) if stops_remaining_reads(&error) => Err(error),
            Err(error)
                if error.detail.is_none()
                    && matches!(
                        error.code,
                        culprit_model::ErrorCode::PermissionDenied | culprit_model::ErrorCode::Unsupported
                    ) =>
            {
                Ok(RequestChecks { rows: BTreeMap::new(), error_code: Some(error.code) })
            }
            Err(error) => Err(error),
        }
    }

    pub async fn verify_task_space_context(
        &mut self,
        initial: &super::database_context::Context,
        observed_until: &str,
    ) -> Result<bool> {
        let (after, _) = self.task_space_context(Some(initial)).await?;
        Ok(initial.same_source(&after) && ObservationBounds::new(observed_until, &after.activity.at).is_some())
    }

    async fn task_space_context(
        &mut self,
        initial: Option<&super::database_context::Context>,
    ) -> Result<(super::database_context::Context, bool)> {
        let (context, row) = match initial {
            Some(initial) => {
                super::database_context::read_again(self, initial, super::database_context::Detail::TaskSpace).await?
            }
            None => super::database_context::read_initial(self, super::database_context::Detail::TaskSpace).await?,
        };
        if !context.database_wide {
            return Err(ActivityContext::visibility_error(&row, &context.activity)?);
        }
        if !context.is_qualified() {
            return Err(CollectionStop::SourceUnavailable.error());
        }
        Ok((context, boolean(&row, "task_space_permission")?))
    }
}

fn hidden() -> culprit_model::Error {
    refused(culprit_model::Error::new(
        culprit_model::ErrorCode::PermissionDenied,
        culprit_model::t!("provider.mssql.task_space.visibility"),
    ))
}

fn admit_profile(context: &super::database_context::Context, profile: TaskSpaceProfile) -> Result<()> {
    let activity = &context.activity;
    let supported = match profile {
        TaskSpaceProfile::Scan => activity.version()?.supports_catalog(),
        TaskSpaceProfile::Collection | TaskSpaceProfile::Question => activity.version()?.supports_task_space(),
    };
    let unqualified_boxed_role = matches!(profile, TaskSpaceProfile::Collection)
        && activity.edition != crate::platform::ENGINE_EDITION_AZURE_SQL_DATABASE
        && activity.writable != Some(true);
    if !supported || unqualified_boxed_role {
        return Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        ));
    }
    if matches!(profile, TaskSpaceProfile::Collection | TaskSpaceProfile::Question)
        && context.connection_generation().is_none_or(|generation| generation == 0)
    {
        return Err(CollectionStop::SourceUnavailable.error());
    }
    Ok(())
}

fn same_statement(before: &ActivityRecord, after: &ActivityRecord) -> bool {
    match (&before.current_locator, &after.current_locator) {
        (Some(before), Some(after)) => {
            before.handle == after.handle
                && before.start == after.start
                && before.end == after.end
                && before.database == after.database
        }
        (None, None) => true,
        _ => false,
    }
}

fn decode(
    row: &NativeRow,
    context: &ActivityContext,
) -> Result<Option<(TaskSpaceObservation, Option<ActivityRecord>)>, RowError> {
    let Some(session) = optional_counter(row, "task_session_id")? else {
        return Ok(None);
    };
    let task = TaskSpaceIdentity {
        session_id: session,
        request_id: integer(row, "task_request_id")?.to_string(),
        execution_context_id: integer(row, "task_execution_context_id")?.to_string(),
    };
    let request = if optional_counter(row, "session_id")?.as_deref() == Some(task.session_id.as_str())
        && optional_counter(row, "request_id")?.as_deref() == Some(task.request_id.as_str())
        && optional_text(row, "session_generation")?.is_some()
        && optional_text(row, "request_generation")?.is_some()
        && integer(row, "scope_basis")? == 1
    {
        rows::record(row)?
    } else {
        None
    };
    let observation = TaskSpaceObservation {
        source: crate::sources::TASK_SPACE.name.into(),
        observed_at: context.at.clone(),
        task,
        native_database_id: integer(row, "task_database_id")?.to_string(),
        bytes_per_page: NATIVE_PAGE_BYTES,
        user_allocated_pages: optional_count(row, "user_allocated_pages")?,
        user_deallocated_pages: optional_count(row, "user_deallocated_pages")?,
        internal_allocated_pages: optional_count(row, "internal_allocated_pages")?,
        internal_deallocated_pages: optional_count(row, "internal_deallocated_pages")?,
        request: request.as_ref().map(|record| record.facts.clone()),
        before_check: None,
        after_check: None,
        statement_identity: None,
        plan_identity: None,
    };
    if !observation.is_valid() {
        return Err(invalid_data().into());
    }
    Ok(Some((observation, request)))
}

fn task_check(check: &Check, record: &ActivityRecord) -> TaskRequestCheck {
    TaskRequestCheck {
        observed_at: check.at.clone(),
        state: match check.request_state(record) {
            RequestState::SameStatement => TaskRequestState::SameStatement,
            RequestState::Missing => TaskRequestState::Missing,
            RequestState::Changed => TaskRequestState::Changed,
            RequestState::Unverified => TaskRequestState::Unverified,
        },
    }
}

fn attach_requests(
    observations: &mut [TaskSpaceObservation],
    frame: ActivityFrame,
    before: &BTreeMap<usize, Check>,
    after: &BTreeMap<usize, Check>,
) -> Result<()> {
    let requests = frame
        .records
        .iter()
        .enumerate()
        .map(|(index, record)| (record.facts.key.clone(), (index, record)))
        .collect::<BTreeMap<_, _>>();
    for row in observations {
        let Some(request) = &row.request else {
            continue;
        };
        let (index, record) = requests.get(&request.key).ok_or_else(invalid_data)?;
        row.before_check = before.get(index).map(|check| task_check(check, record));
        row.after_check = after.get(index).map(|check| task_check(check, record));
        let mut current = (*record).clone();
        if row.request_context() == TaskRequestContext::CheckedAtBounds {
            if matches!(current.current_sql, NativeStatement::Available(_))
                && let (Some(before), Some(after)) = (before.get(index), after.get(index))
                && let Some((statement, plan)) = after.identities(before)
            {
                row.statement_identity = Some(statement);
                row.plan_identity = plan;
            }
        } else {
            current.current_sql = NativeStatement::Unavailable(PayloadUnavailable::Missing);
        }
        row.request = Some(current.into_redacted_point());
    }
    Ok(())
}

#[cfg(test)]
mod tests;
