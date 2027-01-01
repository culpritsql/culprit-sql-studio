//! Explicit task tempdb allocation/deallocation counters shared by scans and collection. Native request IDs are
//! joined context, not a task incarnation or proof that the displayed statement allocated these pages.
//! https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-views/sys-dm-db-task-space-usage-transact-sql
mod declared;
#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;
pub mod sql;
pub use declared::TaskSpace;

use super::participants::{Check, RequestState, withhold_conflicting_locators};
use super::{
    ActivityContext, ActivityFrame, ActivityReader, ActivityRecord, NativeStatement, rows, visibility::refused,
};
use crate::local_source::HiddenServer;
use crate::recorded_troubles::RecordedCase;
use crate::request_work::task_space::{
    HeldTemporarySpace, NativeTaskSpace as TaskSpaceObservation, NativeTaskSpaceSnapshot as TaskSpaceSnapshot,
    TaskRequestCheck, TaskRequestContext, TaskRequestState, TaskSpaceIdentity,
};
use crate::rights;
use crate::row::{
    NativeRow, RowError, boolean, decode_rows, integer, invalid_data, optional_count, optional_counter, optional_text,
};
use crate::session::{ReadError, SqlServerSession, stops_remaining_reads};
use crate::sql_parameter::SqlParameter;
use culprit_check_kit::incident_limit::IncidentLimit;
use culprit_model::plan::PayloadUnavailable;
use culprit_model::{
    ActivityKey, ObservationBounds, Result, SourceFailure,
    coverage::{UnfitRows, UnreadCount},
};
use culprit_protocol::activity::{fitting_parts, possible_rows};
use culprit_protocol::{ActivityDetailStatus, CollectionStop, LocalResourceReadScope, SourcePartition};
use std::collections::BTreeMap;

pub const MAX_NATIVE_ROWS: usize = 200;
const NATIVE_PAGE_BYTES: u32 = 8192;

/// A task with so many pages is worth an incident, so no list may leave it out.
fn much_space() -> i64 {
    let IncidentLimit::Bytes(bytes) = HeldTemporarySpace::KIND.limit else {
        unreachable!("a task is judged by the space that it holds")
    };
    bytes.div_ceil(u64::from(NATIVE_PAGE_BYTES)) as i64
}

pub struct TaskSpaceCapture {
    pub context: super::database_context::Context,
    pub snapshot: TaskSpaceSnapshot,
    pub unread_counts: Vec<UnreadCount>,
    /// The tasks that were left out because their rows can't be true.
    pub unfit_rows: Vec<UnfitRows>,
    pub limited: bool,
    /// SQL Server answered a login without the documented right, so other tasks may be missing.
    pub partly_visible: bool,
    pub partition: SourcePartition,
    pub hidden: HiddenServer,
    pub context_complete: bool,
    pub failure: Option<SourceFailure>,
}

#[derive(Clone, Copy)]
enum TaskSpaceProfile {
    Scan,
    Collection,
    Question,
}

struct RequestChecks {
    rows: BTreeMap<usize, Check>,
    failure: Option<SourceFailure>,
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
        // Without the documented right SQL Server decides. A real pool can show more than the page says.
        let (initial, documented) = self.task_space_context(None).await?;
        admit_profile(&initial, profile)?;
        if let Some(expected) = expected {
            initial.require_place(expected)?;
        }
        self.options.identity = super::IdentityDetail::for_native_edition(initial.activity.edition);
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
        let mut listed = ListedTasks::default();
        let mut failure = None;
        if limited {
            failure = self.add_tasks_with_much_space(&mut listed, &initial, &context, limit).await?;
        }
        let others: Vec<_> = native.iter().filter(|row| !listed.has(row)).take(limit - listed.tasks.len()).collect();
        listed.add(others, |row| self.decode_task(row, &context))?;
        let ListedTasks { tasks: mut observations, requests, unread_counts, mut unfit_rows } = listed;
        // An empty part of the tasks can't mean that none of them uses tempdb. A regular read keeps it as such a part and
        // comes again at its usual time. Whoever asked for the tasks has no answer.
        let is_regular = matches!(profile, TaskSpaceProfile::Collection);
        if !documented && observations.is_empty() && !is_regular {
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
        let details = self.enrich(&mut frame, &selected, self.options.budget.max_sql_bytes.min(16 * 1024)).await?;
        let after = self.task_space_checks(&frame, &indices).await?;
        attach_requests(&mut observations, frame, &before.rows, &after.rows)?;
        // What the checks and the text say can contradict one task, and the others still count.
        let observations = possible_rows(observations, TaskSpaceObservation::is_valid, &mut unfit_rows)?;
        let (final_context, _) = self.task_space_context(Some(&initial)).await?;
        if !initial.same_database(&final_context)
            || ObservationBounds::new(&context.at, &final_context.activity.at).is_none()
        {
            return Err(CollectionStop::SourceChanged.error());
        }
        let detail_failure = match details {
            ActivityDetailStatus::Unavailable { code } => Some(SourceFailure::coded(code, rights::STATE.named)),
            _ => None,
        };
        let context_failure = before.failure.or(after.failure).or(detail_failure);
        let context_complete = context_failure.is_none()
            && observations.iter().all(|row| row.request_context() == TaskRequestContext::CheckedAtBounds);
        let sessions = observations.iter().filter_map(|row| Some(&row.request.as_ref()?.key.session));
        let partition = initial.source_partition()?;
        let hidden = initial.hides(&final_context, &sessions.collect::<Vec<_>>(), &partition)?;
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
            unfit_rows,
            limited,
            partly_visible: !documented,
            partition,
            hidden,
            context_complete,
            failure: context_failure
                .or(failure)
                .or_else(|| (!documented).then(|| SourceFailure::missing(rights::SERVER_STATE.named))),
        })
    }

    /// A cut list can have left out the tasks that matter, so those are asked for on their own.
    ///
    /// If only this fails, the first list is still true. It says that it was cut.
    async fn add_tasks_with_much_space(
        &mut self,
        listed: &mut ListedTasks,
        initial: &super::database_context::Context,
        cut: &ActivityContext,
        limit: usize,
    ) -> Result<Option<SourceFailure>> {
        let reads = initial.activity.request_page_server_read_capability;
        let sql = sql::with_much_space(self.options.identity, reads);
        let asked = vec![SqlParameter::Integer(limit as i64), SqlParameter::Integer(much_space())];
        let rows = match self.io.query(&sql, asked, limit).await.map_err(ReadError::into_error) {
            Ok(rows) => rows,
            Err(error) if stops_remaining_reads(&error) => return Err(error),
            Err(error) => return Ok(Some(SourceFailure::of(&error, rights::SERVER_STATE.named))),
        };
        let first = rows.first().ok_or_else(invalid_data)?;
        let context = ActivityContext::decode(first, &self.host, self.port, self.options.identity)?;
        if !cut.same_source(&context) || ObservationBounds::new(&cut.at, &context.at).is_none() {
            return Err(CollectionStop::SourceChanged.error());
        }
        listed.add(&rows, |row| self.decode_task(row, &context))?;
        Ok(None)
    }

    fn decode_task(&self, row: &NativeRow, context: &ActivityContext) -> Result<Option<ListedTask>, RowError> {
        if *context != ActivityContext::decode(row, &self.host, self.port, self.options.identity)? {
            return Err(CollectionStop::SourceChanged.error().into());
        }
        decode(row, context)
    }

    async fn task_space_checks(&mut self, frame: &ActivityFrame, indices: &[usize]) -> Result<RequestChecks> {
        match self.listed_participants(frame, indices).await {
            Ok(rows) => Ok(RequestChecks { rows, failure: None }),
            Err(error) if stops_remaining_reads(&error) => Err(error),
            Err(error)
                if error.detail.is_none()
                    && matches!(
                        error.code,
                        culprit_model::ErrorCode::PermissionDenied | culprit_model::ErrorCode::Unsupported
                    ) =>
            {
                Ok(RequestChecks {
                    rows: BTreeMap::new(),
                    failure: Some(SourceFailure::of(&error, rights::STATE.named)),
                })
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
        Ok(initial.same_database(&after) && ObservationBounds::new(observed_until, &after.activity.at).is_some())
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
        context.require_database()?;
        Ok((context, boolean(&row, "task_space_permission")?))
    }
}

type ListedTask = (TaskSpaceObservation, Option<ActivityRecord>);

/// Each task once, and each request that they work for.
#[derive(Default)]
struct ListedTasks {
    tasks: Vec<TaskSpaceObservation>,
    requests: BTreeMap<ActivityKey, ActivityRecord>,
    unread_counts: Vec<UnreadCount>,
    unfit_rows: Vec<UnfitRows>,
}

impl ListedTasks {
    fn has(&self, row: &NativeRow) -> bool {
        let task = identity(row).ok().flatten();
        task.is_some_and(|task| self.tasks.iter().any(|listed| listed.task == task))
    }

    /// Adds the rows of one statement. A request that an earlier statement named can run something else by now. Then its
    /// task is left out, because the list was cut anyway.
    fn add<'r>(
        &mut self,
        rows: impl IntoIterator<Item = &'r NativeRow>,
        decode: impl FnMut(&NativeRow) -> Result<Option<ListedTask>, RowError>,
    ) -> Result<()> {
        let tasks: Vec<_> = decode_rows(rows, &mut self.unread_counts, decode)?.into_iter().flatten().collect();
        let part = |(task, _): &ListedTask| task.is_valid().then(|| task.task.clone());
        let mut tasks = fitting_parts(
            tasks,
            part,
            |(_, request)| request.as_ref().map(|record| &record.facts),
            str::cmp,
            &mut self.unfit_rows,
        )?;
        withhold_conflicting_locators(tasks.iter_mut().filter_map(|(_, request)| request.as_mut()));
        for (task, request) in tasks {
            if self.tasks.iter().any(|listed| listed.task == task.task) {
                return Err(invalid_data());
            }
            if let Some(request) = request {
                let key = request.facts.key.clone();
                match self.requests.get(&key) {
                    Some(previous) if same_statement(previous, &request) => {}
                    Some(_) => continue,
                    None => _ = self.requests.insert(key, request),
                }
            }
            self.tasks.push(task);
        }
        Ok(())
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
    if !activity.version()?.supports_catalog() {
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
        (Some(before), Some(after)) => after.continues(before),
        (None, None) => true,
        _ => false,
    }
}

fn identity(row: &NativeRow) -> Result<Option<TaskSpaceIdentity>, RowError> {
    let Some(session_id) = optional_counter(row, "task_session_id")? else {
        return Ok(None);
    };
    Ok(Some(TaskSpaceIdentity {
        session_id,
        request_id: integer(row, "task_request_id")?.to_string(),
        execution_context_id: integer(row, "task_execution_context_id")?.to_string(),
    }))
}

fn decode(row: &NativeRow, context: &ActivityContext) -> Result<Option<ListedTask>, RowError> {
    let Some(task) = identity(row)? else {
        return Ok(None);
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
            // A request can begin its statement after the list. The text that was read is then the one around it, so the task
            // names no statement.
            if current.facts.statement_identity.is_some()
                && matches!(current.current_sql, NativeStatement::Available(_))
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
