//! Page-specific wait rechecks use the shared native request/statement qualification.
use super::super::participants::{self as requests, Check, RequestState};
use super::*;
use crate::activity::reads::sql::NO_SPOOLS;
use crate::activity::waiting_tasks;
use crate::numbers_in_a_text::{is_named, names};
use crate::request_work::page_waits::{PageWaitRecheck, PageWaitRelation, PageWaitRequestState};
use crate::row::NativeRow;
use crate::row::{optional_counter, optional_text};
use culprit_model::wait_resources::ObservedWaitResource;
use culprit_protocol::activity::RequestWork;

pub struct CheckedParticipant {
    pub request: Check,
    task: CheckedTask,
}

enum CheckedTask {
    Seen(TaskPoint),
    NotSeen(PageWaitRelation),
}

struct TaskPoint {
    address: String,
    session: String,
    request: String,
    execution_context: String,
    wait_type: Option<String>,
    resource: Option<String>,
    /// Whether SQL Server was asked for the list of waiting tasks. Otherwise a missing wait means nothing.
    listed: bool,
}

impl TaskPoint {
    fn decode(row: &NativeRow) -> Result<Option<Self>> {
        let Some(address) = optional_text(row, "checked_task_address")? else { return Ok(None) };
        Ok(Some(Self {
            address,
            session: optional_counter(row, "checked_task_session_id")?.ok_or_else(invalid_data)?,
            request: optional_counter(row, "checked_task_request_id")?.ok_or_else(invalid_data)?,
            execution_context: optional_counter(row, "checked_task_execution_context_id")?.ok_or_else(invalid_data)?,
            wait_type: optional_text(row, "checked_task_wait_type")?,
            resource: optional_text(row, "checked_task_resource")?,
            listed: crate::row::boolean(row, "waits_listed")?,
        }))
    }

    fn relation(&self, original: &MssqlPageTaskWait) -> PageWaitRelation {
        if self.address != original.task_address
            || self.session.parse::<u32>().ok() != Some(original.session_id)
            || self.request.parse::<u32>().ok() != Some(original.request_id)
            || self.execution_context.parse::<u32>().ok() != Some(original.execution_context_id)
        {
            return PageWaitRelation::Unqualified;
        }
        let original_source = task_waits::resource(&original.wait_type, &original.resource.native.id);
        if original_source.is_none_or(|resource| {
            !crate::request_work::page_waits::same_sql_server_page(&resource, &original.resource)
        }) {
            return PageWaitRelation::Unqualified;
        }
        match self.wait_type.as_deref() {
            None if !self.listed => PageWaitRelation::Unqualified,
            None => PageWaitRelation::NoLongerObserved,
            Some(wait_type) => {
                let Some(current) =
                    self.resource.as_deref().and_then(|resource| task_waits::resource(wait_type, resource))
                else {
                    return PageWaitRelation::Unqualified;
                };
                if !current.is_valid()
                    || current.native.qualifiers != original.resource.native.qualifiers
                    || PageWaitAddress::parse_sql_server_resource(&current.native.id).is_none()
                {
                    return PageWaitRelation::Unqualified;
                }
                if wait_type == original.wait_type
                    && crate::request_work::page_waits::same_sql_server_page(&current, &original.resource)
                {
                    PageWaitRelation::OriginalObserved
                } else {
                    PageWaitRelation::Different
                }
            }
        }
    }
}

impl CheckedParticipant {
    /// A row that names the task itself, whether it waits or not. If it doesn't, the task has ended.
    pub fn with_its_task(row: &NativeRow) -> Result<Self> {
        let ended = CheckedTask::NotSeen(PageWaitRelation::NoLongerObserved);
        Ok(Self { request: Check::decode(row)?, task: TaskPoint::decode(row)?.map_or(ended, CheckedTask::Seen) })
    }

    pub fn recheck(
        &self,
        record: &super::super::ActivityRecord,
        resource: &ObservedWaitResource,
        task: Option<&MssqlPageTaskWait>,
    ) -> PageWaitRecheck {
        let original = &record.facts;
        let state = match (original.work(), task) {
            // The tasks of one request can disagree about its statement. Then none is named, which isn't the same as
            // having none.
            (RequestWork::Unnamed, Some(_)) => RequestState::Unverified,
            (work, _) => self.request.verified_state(&original.key, work, original.query_hash.as_deref()),
        };
        let wait_type = original.wait.as_ref().and_then(|wait| wait.native_type.as_deref());
        self.task_recheck(self.request.recheck_request(state, wait_type, resource), task)
    }

    pub fn recheck_holder(&self, lookup: &crate::request_work::page_waits::holders::HolderLookup) -> PageWaitRecheck {
        let origin = lookup.origin.as_origin();
        let state = self.request.verified_state(origin.actor, origin.work(), lookup.query_hash.as_deref());
        let checked =
            self.request.recheck_request(state, lookup.participant_wait_type.as_deref(), &lookup.task.resource);
        self.task_recheck(checked, Some(&lookup.task))
    }

    fn task_recheck(&self, mut checked: PageWaitRecheck, task: Option<&MssqlPageTaskWait>) -> PageWaitRecheck {
        if let Some(task) = task
            && checked.request == PageWaitRequestState::SameStatement
        {
            checked.wait = match &self.task {
                CheckedTask::Seen(point) => point.relation(task),
                CheckedTask::NotSeen(relation) => *relation,
            };
        }
        checked
    }
}

impl<R: SqlServerSession> ActivityReader<R> {
    pub(super) async fn page_participants(
        &mut self,
        frame: &ActivityFrame,
        indices: &[usize],
        candidates: &[Candidate],
    ) -> Result<BTreeMap<usize, CheckedParticipant>> {
        let tasks = candidates
            .iter()
            .filter_map(|candidate| candidate.task_wait.as_ref().map(|task| (candidate.record, task)))
            .collect::<BTreeMap<_, _>>();
        if tasks.is_empty() {
            let gone = || CheckedTask::NotSeen(PageWaitRelation::NoLongerObserved);
            let checks = self.listed_participants(frame, indices).await?;
            return Ok(checks
                .into_iter()
                .map(|(index, request)| (index, CheckedParticipant { request, task: gone() }))
                .collect());
        }
        let addresses = names(tasks.values().map(|task| &task.task_address));
        let parameters = vec![requests::listed_requests(frame, indices)?, addresses];
        let sql = checks_with_tasks();
        let rows = self.io.query(&sql, parameters, indices.len() + tasks.len()).await.map_err(ReadError::into_error)?;
        let listed = crate::row::boolean(rows.first().ok_or_else(invalid_data)?, "waits_listed")?;
        let (mut checks, mut points) = (Vec::new(), BTreeMap::new());
        for row in &rows {
            if optional_counter(row, "ordinal")?.is_some() {
                let check = Check::decode(row)?;
                checks.push((check.ordinal, check));
            }
            if let Some(point) = TaskPoint::decode(row)?
                && points.insert(point.address.clone(), point).is_some()
            {
                return Err(invalid_data());
            }
        }
        // A task that isn't in a complete list doesn't wait for a page any more.
        let not_seen = if listed { PageWaitRelation::NoLongerObserved } else { PageWaitRelation::Unqualified };
        let of_request = |(index, request)| {
            let point = tasks.get(&index).and_then(|task| points.remove(&task.task_address));
            (
                index,
                CheckedParticipant { request, task: point.map_or(CheckedTask::NotSeen(not_seen), CheckedTask::Seen) },
            )
        };
        Ok(requests::by_index(indices, checks)?.into_iter().map(of_request).collect())
    }
}

const TASK: [(&str, &str, &str); 6] = [
    ("checked_task_address", "varchar(16)", "CONVERT(varchar(16),w.task_address,2)"),
    ("checked_task_session_id", "smallint", "w.session_id"),
    ("checked_task_request_id", "int", "r.request_id"),
    ("checked_task_execution_context_id", "int", "w.exec_context_id"),
    ("checked_task_wait_type", "nvarchar(60)", "w.wait_type"),
    ("checked_task_resource", "nvarchar(3072)", "w.resource_description"),
];

/// Each request that `@P1` lists, and as a row of its own each task that `@P2` names and that still waits for a page. The view
/// comes first in its part, because every look at it costs the same again.
pub(crate) fn checks_with_tasks() -> String {
    let columns = |of: fn(&(&str, &str, &str)) -> String| TASK.iter().map(of).collect::<Vec<_>>().join(",");
    let no_task = columns(|(name, kind, _)| format!("CAST(NULL AS {kind}) AS {name}"));
    let task = columns(|(name, _, value)| format!("{value} AS {name}"));
    let requests = requests::listed_checks(&format!(",@waits_listed AS waits_listed,{no_task}"));
    let asked = is_named("CONVERT(varchar(16),waiting_task_address,2)", "@P2");
    let tasks = format!(
        "SELECT {no_check},@waits_listed,{task}\nFROM {waiting} w\nJOIN sys.dm_exec_requests r ON {of_request}",
        no_check = requests::no_check(),
        of_request = waiting_tasks::OF_REQUEST,
        waiting = waiting_tasks::relation(&format!("{} AND {asked}", waiting_tasks::FOR_A_PAGE)),
    );
    format!(
        "DECLARE /* culprit */ @at datetime2=SYSUTCDATETIME();\n{}{}{}",
        waiting_tasks::UNLISTED,
        waiting_tasks::list_them(),
        waiting_tasks::only_if_listed(
            &format!("{requests}\nUNION ALL\n{tasks}\n{NO_SPOOLS}"),
            &format!("{requests}\n{NO_SPOOLS}"),
        ),
    )
}

impl Check {
    pub fn recheck_wait_lookup(
        &self,
        lookup: &crate::request_work::page_waits::capture::PageWaitLookup,
    ) -> PageWaitRecheck {
        let origin = lookup.origin.as_origin();
        let state = self.verified_state(origin.actor, origin.work(), lookup.query_hash.as_deref());
        self.recheck_request(state, Some(&lookup.wait_type), &lookup.resource)
    }

    fn recheck_request(
        &self,
        state: RequestState,
        original_wait_type: Option<&str>,
        resource: &ObservedWaitResource,
    ) -> PageWaitRecheck {
        let request = match state {
            RequestState::SameStatement => PageWaitRequestState::SameStatement,
            RequestState::Missing => PageWaitRequestState::Missing,
            RequestState::Changed => PageWaitRequestState::Changed,
            RequestState::Unverified => PageWaitRequestState::Unverified,
        };
        let wait = if request == PageWaitRequestState::SameStatement {
            match self.wait_type.as_deref() {
                None => PageWaitRelation::NoLongerObserved,
                Some(native) if Some(native) != original_wait_type => PageWaitRelation::Different,
                Some(_) => match self.resource.as_deref().filter(|resource| !resource.is_empty()) {
                    Some(current) if current == resource.native.id => PageWaitRelation::OriginalObserved,
                    Some(_) => PageWaitRelation::Different,
                    None => PageWaitRelation::Unqualified,
                },
            }
        } else {
            PageWaitRelation::Unqualified
        };
        PageWaitRecheck { observed_at: self.at.clone(), request, wait }
    }
}
