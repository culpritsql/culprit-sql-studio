use super::super::busy_page::TEMPDB;
use super::super::holders::{HolderLookup, MssqlPageTaskHolderPoint, PageTaskHolderObservation};
use super::super::writers::PageWriterTargetState;
use super::*;
use crate::request_work::participant::Place;
use culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE;
use culprit_protocol::activity::ActivityRequestFocus;

impl<Request: PageWaitRequest> PageWaitObservation<Request> {
    pub fn supports_task_holders(&self, target: &CollectionTarget) -> bool {
        self.has_task_in_memory()
            && Place::of(target).is_some_and(|place| match place {
                Place::Database(_) if self.target.is_some() => {
                    self.resolution == PageWaitResolution::ObservedAtBothBounds
                        && self.target.as_ref().is_some_and(|target| target.is_identified())
                }
                // SQL Server says who holds a page without saying what the page is. In tempdb it's looked at once, or never
                // by a login that sees only its own database. An older server never says what a page is.
                Place::Database(_) => {
                    let in_tempdb = self.observed_address.is_some_and(|page| page.database_id == TEMPDB);
                    place.holds(&self.request)
                        && match self.resolution {
                            PageWaitResolution::ReadOnce => self.statement_identity.is_some(),
                            PageWaitResolution::PermissionDenied => in_tempdb,
                            resolution => resolution == PageWaitResolution::Unsupported,
                        }
                }
                // It says so for a page of any database, also if the login may not see what the page is.
                Place::Server => {
                    place.holds(&self.request) && (self.statement_identity.is_some() || self.has_unread_task_page())
                }
            })
    }
}

impl<Request> PageWaitObservation<Request> {
    /// A task waits for a page in memory, and the login may not see what that page is.
    pub fn hides_task_page(&self) -> bool {
        self.has_task_in_memory() && self.resolution == PageWaitResolution::PermissionDenied
    }

    /// The same, or the server is too old to say what a page is. Either way nothing was checked again.
    fn has_unread_task_page(&self) -> bool {
        self.hides_task_page() || self.has_task_in_memory() && self.resolution == PageWaitResolution::Unsupported
    }

    fn has_task_in_memory(&self) -> bool {
        self.task_wait.as_ref().is_some_and(|task| task.resource.kind == WaitResourceKind::MemoryPage)
    }
}

impl<Request: PageWaitRequest> PageWaitObservation<Request> {
    /// The statement that ran while the task waited. Nothing is checked again for a page that nobody could look at, so there
    /// the request's own row of the same read names it.
    pub fn waiting_statement(&self) -> Option<&NativeIdentity> {
        let own = || self.request.statement_identity().filter(|_| self.has_unread_task_page());
        self.statement_identity.as_ref().or_else(own)
    }
}

/// A checked task and its original page. A coordinator's current wait cannot
/// identify a parallel task or fill in a missing task generation.
struct TaskSelection<'a> {
    wait: MappedWait<'a>,
    task: &'a MssqlPageTaskWait,
    observed_until: &'a str,
}

impl TaskSelection<'_> {
    fn matches_page<Request: PageWaitRequest>(&self, page: &PageWaitObservation<Request>) -> bool {
        self.wait.matches_original(page)
            && page.task_wait.as_ref() == Some(self.task)
            && page.observed_until == self.observed_until
    }

    fn accepts_observation<Request: PageWaitRequest>(
        &self,
        context: &NativeReadContext,
        row: &PageTaskHolderObservation<Request>,
    ) -> bool {
        row.is_valid()
            && (row.target_state != PageWriterTargetState::NotCompared || self.wait.target.is_none())
            && self.wait.contains_result(context, self.observed_until, &row.observed_from, &row.observed_until)
            && self.matches_current_page(row)
            && (row.target_state != PageWriterTargetState::ChangedTarget
                || row
                    .page
                    .as_ref()
                    .and_then(|page| page.target.as_deref())
                    .is_some_and(|target| self.changed_target(target))
                || row.final_target.as_ref().is_some_and(|check| self.changed_target(&check.target)))
            && self.matches_current_task(row.after_task.as_ref(), &row.after)
            && [&row.before, &row.after].into_iter().all(|point| {
                point.database_writable == context.database_writable
                    && point.holder.request.as_ref().is_none_or(|request| {
                        Place::of(self.wait.origin.target).is_some_and(|place| place.holds(&**request))
                    })
            })
    }

    fn changed_target(&self, current: &MappedPageTarget) -> bool {
        self.wait.target.is_some_and(|target| current.is_still(target) == Some(false))
    }

    fn matches_current_page<Request: PageWaitRequest>(&self, row: &PageTaskHolderObservation<Request>) -> bool {
        let Some(page) = &row.page else {
            return !matches!(
                row.target_state,
                PageWriterTargetState::CurrentMapped | PageWriterTargetState::NotCompared
            );
        };
        page.request.key() == self.wait.origin.actor
            && self.wait.in_original_place(page)
            && same_sql_server_page(&page.resource, &self.task.resource)
            && page.observed_address == Some(self.wait.address)
            && (row.before.request != PageWaitRequestState::SameStatement
                || self.wait.origin.work().goes_on_as(page.request.work()))
            && self.matches_current_task(page.task_wait.as_ref(), &row.before)
            && (row.target_state != PageWriterTargetState::CurrentMapped
                || page.resolution == PageWaitResolution::ObservedAtBothBounds
                    && page.target.as_deref().is_some_and(|target| self.wait.matches_target(target)))
    }

    fn matches_current_task<Request>(
        &self,
        task: Option<&MssqlPageTaskWait>,
        point: &MssqlPageTaskHolderPoint<Request>,
    ) -> bool {
        task.is_none_or(|task| {
            task.matches_activity_key(self.wait.origin.actor)
                && (point.wait != PageWaitRelation::OriginalObserved
                    || task.task_address == self.task.task_address
                        && task.execution_context_id == self.task.execution_context_id
                        && task.wait_type == self.task.wait_type
                        && same_sql_server_page(&task.resource, &self.task.resource))
        })
    }
}

#[derive(Serialize, Deserialize, TS, Clone, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[derive(culprit_model::EngineOwners)]
#[engine_owners(api = culprit_model, id = culprit_model::EngineId, fixed = crate::ID)]
pub struct PageTaskHolderFocus<Row> {
    /// The original request owns its generations. A parallel task need not share its coordinator's wait type.
    pub participant: ActivityRequestFocus<Row>,
    pub page: DiagnosticEvidenceRef,
    pub address: PageWaitAddress,
    pub task: MssqlPageTaskWait,
    /// What the page belonged to. `None` if a poll of a whole server saw the wait: its connection has the catalog of one
    /// database only. `None` too for a page of tempdb, and before SQL Server 2019. The server says who holds the page all
    /// the same.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub target: Option<Box<MappedPageTarget>>,
    pub original_observed_until: String,
}

/// Only a native role observed at the page point can corroborate the coordinator's role.
/// A paired population also names the exact activity capture, even before a holder lookup.
pub(crate) fn matches_task_origin<Row>(
    source: &impl PageCapture<Row>,
    parent: &DiagnosticEvidenceRef,
    role: Option<bool>,
) -> bool {
    source.activity_receipt().is_none_or(|activity| parent.belongs_to(activity))
        && source.observed_role().is_ok_and(|observed| observed == role)
}

impl<N: RequestSession, L: ActivityLock> PageTaskHolderFocus<RequestPoint<N, L>> {
    fn native_selection(&self) -> Option<TaskSelection<'_>> {
        if !self.participant.is_valid()
            || self.participant.statement_identity.is_none()
            || self.participant.source != ACTIVITY_SESSIONS_SOURCE
            || !Place::of(&self.participant.target).is_some_and(|place| place.is_of(&self.participant.original))
        {
            return None;
        }
        let origin = self.participant.request_origin();
        let task = &self.task;
        let wait = MappedWait::new(
            &self.participant,
            &self.page,
            &task.resource,
            self.address,
            self.target.as_deref(),
            Some(task),
        )?;
        let observed_until = self.original_observed_until.as_str();
        (task.is_valid()
            && task.matches_activity_key(origin.actor)
            && ObservationBounds::new(origin.observed_at, &task.observed_at).is_some()
            && ObservationBounds::new(&task.observed_at, observed_until).is_some())
        .then_some(TaskSelection { wait, task, observed_until })
    }

    pub fn is_valid(&self) -> bool {
        self.native_selection().is_some()
    }

    pub fn lookup(&self) -> Result<HolderLookup>
    where
        Self: Serialize,
    {
        Ok(HolderLookup {
            origin: self.participant.request_origin().into_owned(),
            epoch: self.participant.epoch.clone(),
            query_hash: self.participant.original.query_hash.clone(),
            participant_wait_type: self.participant.original.wait.as_ref().and_then(|wait| wait.native_type.clone()),
            key: self.key()?,
            address: self.address,
            task: self.task.clone(),
            target: self.target.clone(),
            original_observed_until: self.original_observed_until.clone(),
        })
    }

    pub fn key(&self) -> Result<String>
    where
        Self: Serialize,
    {
        self.native_selection().ok_or_else(|| culprit_model::locate_error!(CollectionStop::InvalidPage.error()))?;
        self.encoded_key()
    }

    fn encoded_key(&self) -> Result<String>
    where
        Self: Serialize,
    {
        culprit_protocol::capture_id(&("page-task-holder-focus-v1", self))
    }

    /// Storage authentication is the caller's responsibility. This comparison never replaces the original
    /// task or request with a later sample or assumes that a reused task address has its own generation.
    pub fn matches_page(
        &self,
        source: &impl PageCapture<RequestPoint<N, L>>,
        row: &PageWaitObservation<RequestPoint<N, L>>,
        reference: &DiagnosticEvidenceRef,
    ) -> bool {
        self.native_selection().is_some_and(|selected| {
            selected.wait.belongs_to(source, row, reference)
                && matches_task_origin(source, &self.participant.parent, self.participant.database_writable)
                && selected.matches_page(row)
        })
    }

    pub fn matches_activity_frame(
        &self,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, impl ActivityFocusSource>,
    ) -> bool
    where
        RequestPoint<N, L>: Clone + PartialEq,
    {
        self.is_valid() && self.participant.matches_frame(frame)
    }

    pub fn accepts_observation(
        &self,
        context: &NativeReadContext,
        row: &PageTaskHolderObservation<RequestPoint<N, L>>,
    ) -> bool
    where
        Self: Serialize,
    {
        self.native_selection().is_some_and(|selected| {
            self.encoded_key().is_ok_and(|key| key == row.focus_key) && selected.accepts_observation(context, row)
        })
    }

    pub(crate) fn matches_snapshot<D>(
        &self,
        snapshot: &StateSnapshotDescription<D>,
        database_writable: Option<bool>,
    ) -> bool {
        self.is_valid()
            && crate::request_work::page_waits::holders::validates_scope_header(
                snapshot.records,
                &snapshot.sources,
                database_writable,
                self.participant.database_writable,
                &self.original_observed_until,
                &snapshot.observed_from,
            )
    }
}

#[cfg(test)]
mod tests;
