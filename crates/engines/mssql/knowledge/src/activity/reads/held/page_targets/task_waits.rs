//! One native waiting-task projection/decoder. Original request facts are never rewritten from task waits.
//! Permissions and native fields: https://learn.microsoft.com/sql/relational-databases/system-dynamic-management-objects/sys-dm-os-waiting-tasks-transact-sql
use super::*;
use crate::activity::reads::held::ActivityRecord;
use crate::activity::reads::held::participants::withhold_conflicting_locators;
use crate::activity::reads::roster::SessionNumber;
use crate::diagnostic_signal::PAGE_TASK_WAIT;
use crate::numbers_in_a_text::names;
use crate::request_work::works_there;
use crate::row::{NativeRow, Val};
use crate::row::{RowError, optional_count, optional_text};
use culprit_check_kit::incident_limit::IncidentLimit;
use culprit_model::{ActivityKey, SourceFailure};
use culprit_protocol::activity::fitting_parts;

#[cfg(any(test, feature = "native-test-support"))]
pub mod fixture;

pub const FIELDS: &[(&str, &str, &str)] = &[
    ("task_address", "varchar(16)", "CONVERT(varchar(16),w.task_address,2)"),
    ("task_session_id", "smallint", "w.session_id"),
    ("task_request_id", "int", "task.request_id"),
    ("task_execution_context_id", "int", "w.exec_context_id"),
    ("task_wait_type", "nvarchar(60)", "w.wait_type"),
    ("task_wait_duration_ms", "bigint", "w.wait_duration_ms"),
    ("task_resource_description", "nvarchar(3072)", "w.resource_description"),
    ("task_resource_address", "varchar(16)", "CONVERT(varchar(16),w.resource_address,2)"),
    ("task_blocking_address", "varchar(16)", "CONVERT(varchar(16),w.blocking_task_address,2)"),
    ("task_blocking_session_id", "smallint", "w.blocking_session_id"),
    ("task_blocking_execution_context_id", "int", "w.blocking_exec_context_id"),
];

pub fn projection() -> String {
    FIELDS.iter().map(|(name, _, expression)| format!("{expression} AS {name}")).collect::<Vec<_>>().join(",")
}

pub fn gated_projection(predicate: &str) -> String {
    FIELDS
        .iter()
        .map(|(name, _, expression)| format!("CASE WHEN {predicate} THEN {expression} END AS {name}"))
        .collect::<Vec<_>>()
        .join(",")
}

pub fn empty_projection() -> String {
    FIELDS.iter().map(|(name, kind, _)| format!("CAST(NULL AS {kind}) AS {name}")).collect::<Vec<_>>().join(",")
}

pub struct Population {
    pub frame: ActivityFrame,
    pub tasks: Vec<Option<MssqlPageTaskWait>>,
    pub limited: bool,
    /// Why these aren't all tasks that waited for a page. Nobody asked for them if there is one request alone.
    pub unread: Option<UnreadTasks>,
    /// What SQL Server said when it didn't show any task.
    pub refusal: Option<Error>,
    /// Why those who have waited for long may be missing from a cut list.
    pub long_waits_failure: Option<SourceFailure>,
}

impl Population {
    /// The source keeps its original broad-read limit/visibility facts. Unrelated or changed actors cannot
    /// consume a page slot, SQL payload or index lookup justified by a different original capture.
    ///
    /// `database` is the only one that these requests may have worked in. A server has more than one.
    pub fn retain_requests(&mut self, requests: &[ActivityRequestSelector], database: Option<u32>) {
        let selectors =
            requests.iter().map(|request| (&request.key, &request.statement_identity)).collect::<BTreeMap<_, _>>();
        let records = std::mem::take(&mut self.frame.records);
        let tasks = std::mem::take(&mut self.tasks);
        for (record, task) in records.into_iter().zip(tasks) {
            if !works_there(record.facts.scope)
                || selectors.get(&record.facts.key).is_none_or(|identity| {
                    record.facts.statement_identity.as_ref() != Some(*identity)
                        || record.current_locator.as_ref().is_none_or(|locator| {
                            database.is_some_and(|asked| u32::try_from(locator.database).ok() != Some(asked))
                                || locator.statement().as_ref() != Some(*identity)
                        })
                })
            {
                continue;
            }
            self.frame.records.push(record);
            self.tasks.push(task);
        }
    }
}

pub fn decode(row: &NativeRow, at: &str) -> Result<Option<MssqlPageTaskWait>, RowError> {
    let Some(task_address) = optional_text(row, "task_address")? else {
        if FIELDS.iter().any(|(name, _, _)| !matches!(super::super::rows::value(row, name), Ok(Val::Null))) {
            return Err(invalid_data().into());
        }
        return Ok(None);
    };
    let wait_type = crate::row::text(row, "task_wait_type")?;
    // SQL Server can list a task for a page and name no page. Then nobody can say what it waits for.
    let Some(native_resource) = optional_text(row, "task_resource_description")? else { return Ok(None) };
    let resource = resource(&wait_type, &native_resource).ok_or_else(invalid_data)?;
    let number = |name| crate::row::code::<u32>(row, name);
    let signed = |name| crate::row::optional_number_id::<i32>(row, name);
    let task = MssqlPageTaskWait {
        observed_at: at.into(),
        task_address,
        session_id: number("task_session_id")?,
        request_id: number("task_request_id")?,
        execution_context_id: number("task_execution_context_id")?,
        wait_type,
        wait_duration_ms: optional_count(row, "task_wait_duration_ms")?,
        resource,
        resource_address: optional_text(row, "task_resource_address")?,
        blocking_task_address: optional_text(row, "task_blocking_address")?,
        blocking_session_id: signed("task_blocking_session_id")?,
        blocking_execution_context_id: signed("task_blocking_execution_context_id")?,
    };
    if task.is_valid() { Ok(Some(task)) } else { Err(invalid_data().into()) }
}

pub fn resource(wait_type: &str, description: &str) -> Option<ObservedWaitResource> {
    let kind = if wait_type.starts_with("PAGELATCH_") {
        WaitResourceKind::MemoryPage
    } else if wait_type.starts_with("PAGEIOLATCH_") {
        WaitResourceKind::PageIo
    } else {
        return None;
    };
    Some(ObservedWaitResource {
        kind,
        native: NativeIdentity::new(description).qualified("source", "sys.dm_os_waiting_tasks.resource_description"),
    })
}

impl<R: SqlServerSession> ActivityReader<R> {
    async fn page_rows(
        &mut self,
        wanted: TaskRows,
        asked: Option<&BTreeSet<SessionNumber>>,
        limit: usize,
        shortest_wait_ms: i64,
    ) -> Result<Vec<NativeRow>> {
        let (identity, reads) = (self.options.identity, self.request_page_server_read_capability);
        let sql = sql::observation(identity, reads, wanted);
        let sessions = asked.map(|sessions| names(sessions.iter()));
        let parameters = vec![
            SqlParameter::Integer(limit as i64 + 1),
            sessions.unwrap_or(SqlParameter::NullText),
            SqlParameter::Integer(shortest_wait_ms),
            SqlParameter::Integer(self.census_scope.native_parameter()),
        ];
        self.io.query(&sql, parameters, limit + 1).await.map_err(ReadError::into_error)
    }

    /// The waits of these requests, or of everybody.
    pub async fn page_population(
        &mut self,
        wanted: TaskRows,
        requests: Option<&[ActivityRequestSelector]>,
    ) -> Result<Population> {
        if self.observed {
            return Err(invalid_data());
        }
        self.observed = true;
        let limit = self.options.budget.max_snapshot_rows.min(MAX_PAGE_WAIT_OBSERVATIONS as u32) as usize;
        let connection = self.connection_generation();
        let asked = requests.map(sessions_of).transpose()?;
        let (mut wanted, mut refusal) = (wanted, None);
        let rows = match self.page_rows(wanted, asked.as_ref(), limit, 0).await {
            Err(error) if wanted == TaskRows::Asked && self.only_refused(connection, &error) => {
                (wanted, refusal) = (TaskRows::Refused, Some(error));
                self.page_rows(wanted, asked.as_ref(), limit, 0).await?
            }
            rows => rows?,
        };
        if rows.len() > limit + 1 {
            return Err(invalid_data());
        }
        let all = self.page_list(&rows)?;
        let unread = if refusal.is_some() || !all.documented {
            Some(UnreadTasks::RightMissing)
        } else {
            (!all.listed).then_some(UnreadTasks::ManyLockWaits)
        };
        if asked.is_some() {
            self.has_every_row()?;
        }
        let context = all.context.clone();
        let limited = rows.len() > limit;
        let (mut lists, mut long_waits_failure) = (vec![all], None);
        // A cut list can have left out those who have waited for long, and they are what matters. If only this question
        // fails, the first list is still true. It says that it was cut.
        if limited {
            match self.page_rows(wanted, asked.as_ref(), limit, long_wait_ms()).await {
                Ok(rows) => {
                    let long = self.page_list(&rows)?;
                    if !context.same_source(&long.context) || !chronological(&[&context.at, &long.context.at]) {
                        return Err(CollectionStop::SourceChanged.error());
                    }
                    lists.insert(0, long);
                }
                Err(error) if stops_remaining_reads(&error) => return Err(error),
                Err(error) => long_waits_failure = Some(SourceFailure::of(&error, crate::rights::SERVER_STATE.named)),
            }
        }
        let mut identities = BTreeSet::new();
        let found = lists.into_iter().flat_map(|list| list.waits);
        let (mut records, tasks): (Vec<_>, Vec<_>) =
            found.filter(|(record, task)| identities.insert(identity(record, task.as_ref()))).take(limit).unzip();
        withhold_conflicting_locators(&mut records);
        let frame = ActivityFrame { context, records };
        Ok(Population { frame, tasks, limited, unread, refusal, long_waits_failure })
    }

    /// One answer. All of its rows are from the same moment and the same place, and it names nobody twice. A wait that it does
    /// name twice can be for two pages, so neither of them is followed.
    fn page_list(&mut self, rows: &[NativeRow]) -> Result<PageList> {
        let first = rows.first().ok_or_else(invalid_data)?;
        let context = ActivityContext::decode(first, &self.host, self.port, self.options.identity)?;
        let documented = crate::row::boolean(first, "task_visibility")?;
        let listed = crate::row::boolean(first, "waits_listed")?;
        let mut waits = Vec::new();
        let engine = self.io.engine();
        for row in rows {
            let checked = ActivityContext::decode(row, &self.host, self.port, self.options.identity)?;
            if context != checked
                || crate::row::boolean(row, "task_visibility")? != documented
                || crate::row::boolean(row, "waits_listed")? != listed
            {
                return Err(CollectionStop::SourceChanged.error());
            }
            let read = super::super::rows::request_with(row, engine, |row| decode(row, &context.at))?;
            let Some((record, task)) = read else { continue };
            // A request that waits for a page itself has a row of its own, so this task is all that is left out.
            if task.is_none() && optional_text(row, "task_address")?.is_some() {
                continue;
            }
            if task.is_some() && !listed {
                return Err(invalid_data());
            }
            waits.push((record, task));
        }
        let part = |(record, task): &(ActivityRecord, Option<MssqlPageTaskWait>)| {
            task.as_ref().is_none_or(|task| works_for(task, record)).then(|| identity(record, task.as_ref()))
        };
        let waits = fitting_parts(waits, part, |(record, _)| Some(&record.facts), str::cmp, &mut self.unfit)?;
        if !self.census_scope.is_database() {
            self.census_scope.validate_rows(waits.iter().map(|(record, _)| &record.facts.scope))?;
        }
        Ok(PageList { context, documented, listed, waits })
    }

    pub async fn enrich_page_participants(
        &mut self,
        frame: &mut ActivityFrame,
        keys: &BTreeSet<ActivityKey>,
    ) -> Result<()> {
        let mut unique = BTreeMap::new();
        for record in &frame.records {
            unique.entry(record.facts.key.clone()).or_insert_with(|| record.clone());
        }
        let mut selected = ActivityFrame { context: frame.context.clone(), records: unique.into_values().collect() };
        self.enrich(&mut selected, keys, MAX_SQL_BYTES).await?;
        for record in &mut frame.records {
            if let Some(enriched) = selected.records.iter().find(|selected| selected.facts.key == record.facts.key) {
                record.current_sql = enriched.current_sql.clone();
                record.facts.code = enriched.facts.code.clone();
            }
        }
        Ok(())
    }
}

struct PageList {
    context: ActivityContext,
    documented: bool,
    listed: bool,
    waits: Vec<(ActivityRecord, Option<MssqlPageTaskWait>)>,
}

fn works_for(task: &MssqlPageTaskWait, record: &ActivityRecord) -> bool {
    let request = record.facts.key.request.as_ref().and_then(|request| request.id.parse().ok());
    record.facts.key.session.id.parse() == Ok(task.session_id) && request == Some(task.request_id)
}

/// A request, or one of its tasks.
fn identity(record: &ActivityRecord, task: Option<&MssqlPageTaskWait>) -> (ActivityKey, Option<(String, u32)>) {
    let task = task.map(|task| (task.task_address.clone(), task.execution_context_id));
    (record.facts.key.clone(), task)
}

/// A task that has waited for so long is worth an incident, so no list may leave it out.
fn long_wait_ms() -> i64 {
    let IncidentLimit::Wait(limit) = PAGE_TASK_WAIT.limit else {
        unreachable!("the wait for a page is judged by its time")
    };
    limit.lasts_ms as i64
}

fn sessions_of(requests: &[ActivityRequestSelector]) -> Result<BTreeSet<SessionNumber>> {
    requests.iter().map(|request| request.key.session.id.parse().map_err(|_| invalid_data())).collect()
}

#[cfg(any(test, feature = "native-test-support"))]
pub fn no_task(row: &NativeRow) -> NativeRow {
    let mut fields = row.columns().map(|(name, value)| (name, value.clone())).collect::<Vec<_>>();
    fields.extend(FIELDS.iter().map(|(name, _, _)| (*name, Val::Null)));
    fields.extend([("task_visibility", Val::Bool(true)), ("waits_listed", Val::Bool(true))]);
    NativeRow::of(&fields)
}

#[cfg(test)]
mod tests;
