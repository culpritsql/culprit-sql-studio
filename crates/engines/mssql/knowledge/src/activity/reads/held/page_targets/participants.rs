//! Page-specific wait rechecks use the shared native request/statement qualification.
use super::super::participants::{Check, RequestState};
use super::*;
use crate::request_work::page_waits::{PageWaitRecheck, PageWaitRelation, PageWaitRequestState};
use crate::row::NativeRow;
use crate::row::{optional_counter, optional_text};
use culprit_model::wait_resources::ObservedWaitResource;
use culprit_protocol::activity::RequestWork;

pub struct CheckedParticipant {
    pub request: Check,
    task: Option<TaskPoint>,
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
    pub fn decode(row: &NativeRow, task_expected: bool) -> Result<Self> {
        Ok(Self { request: Check::decode(row)?, task: if task_expected { TaskPoint::decode(row)? } else { None } })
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
            checked.wait = self.task.as_ref().map_or(PageWaitRelation::NoLongerObserved, |point| point.relation(task));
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
            return self.request_participants(frame, indices).await.map(|checks| {
                checks
                    .into_iter()
                    .map(|(ordinal, request)| (ordinal, CheckedParticipant { request, task: None }))
                    .collect()
            });
        }
        let mut selectors = String::from("<tasks>");
        for (&ordinal, task) in &tasks {
            selectors.push_str(&format!(
                "<task ordinal=\"{ordinal}\" address=\"{}\" session=\"{}\" request=\"{}\" context=\"{}\"/>",
                task.task_address, task.session_id, task.request_id, task.execution_context_id
            ));
        }
        selectors.push_str("</tasks>");
        let rows = self
            .io
            .query(
                &participants_sql(),
                vec![
                    SqlParameter::Text(super::super::participants::selectors(frame, indices)?),
                    SqlParameter::Text(selectors),
                ],
                indices.len(),
            )
            .await
            .map_err(ReadError::into_error)?;
        if rows.len() != indices.len() {
            return Err(invalid_data());
        }
        let mut checked = BTreeMap::new();
        for row in &rows {
            let ordinal = crate::row::code::<usize>(row, "ordinal")?;
            let participant = CheckedParticipant::decode(row, tasks.contains_key(&ordinal))?;
            if !indices.contains(&ordinal) || checked.insert(ordinal, participant).is_some() {
                return Err(invalid_data());
            }
        }
        Ok(checked)
    }
}

pub(crate) fn participants_sql() -> String {
    crate::activity::checked_page_wait_participants(super::super::participants::CHECK_COLUMNS)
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
