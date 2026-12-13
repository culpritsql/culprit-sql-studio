use super::super::holders::{MssqlPageTaskHolderPoint, PageTaskHolderObservation};
use super::super::writers::PageWriterTargetState;
use super::*;
use culprit_protocol::activity::ACTIVITY_SESSIONS_SOURCE;

impl<Request: PageWaitRequest> PageWaitObservation<Request> {
    pub fn supports_task_holders(&self, target: &CollectionTarget) -> bool {
        self.task_wait.as_ref().is_some_and(|task| task.resource.kind == WaitResourceKind::MemoryPage)
            && target.database().is_some()
            && self.resolution == PageWaitResolution::ObservedAtBothBounds
            && self.target.as_ref().is_some_and(|target| target.writer_target_key().is_ok())
    }
}

/// A checked task and its original page. A coordinator's current wait cannot
/// identify a parallel task or fill in a missing task generation.
pub struct TaskSelection<'a> {
    wait: MappedWait<'a>,
    task: &'a MssqlPageTaskWait,
    observed_until: &'a str,
}

impl<'a> TaskSelection<'a> {
    pub fn accepts_participant(source: &str, scope: ActivityScopeBasis) -> bool {
        source == ACTIVITY_SESSIONS_SOURCE && scope == ActivityScopeBasis::RequestDatabase
    }

    pub fn new(
        origin: RequestOrigin<'a>,
        reference: &'a DiagnosticEvidenceRef,
        address: PageWaitAddress,
        target: &'a MappedPageTarget,
        task: &'a MssqlPageTaskWait,
        observed_until: &'a str,
    ) -> Option<Self> {
        let wait = MappedWait::new(origin, reference, &task.resource, address, target, Some(task))?;
        (task.is_valid()
            && task.matches_activity_key(origin.actor)
            && ObservationBounds::new(origin.observed_at, &task.observed_at).is_some()
            && ObservationBounds::new(&task.observed_at, observed_until).is_some())
        .then_some(Self { wait, task, observed_until })
    }

    pub fn matches_page<Request: PageWaitRequest>(&self, page: &PageWaitObservation<Request>) -> bool {
        self.wait.matches_original(page)
            && page.task_wait.as_ref() == Some(self.task)
            && page.observed_until == self.observed_until
    }

    pub fn accepts_observation<Request: PageWaitRequest>(
        &self,
        context: &NativeReadContext,
        row: &PageTaskHolderObservation<Request>,
    ) -> bool {
        row.is_valid()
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
                        self.wait.origin.target.database().is_some_and(|db| request.fits_database(&db.database))
                    })
            })
    }

    fn changed_target(&self, current: &MappedPageTarget) -> bool {
        current.writer_target_key().is_ok_and(|key| self.wait.target.writer_target_key().ok() != Some(key))
    }

    fn matches_current_page<Request: PageWaitRequest>(&self, row: &PageTaskHolderObservation<Request>) -> bool {
        let Some(page) = &row.page else {
            return row.target_state != PageWriterTargetState::CurrentMapped;
        };
        page.request.key() == self.wait.origin.actor
            && self.wait.in_original_database(page)
            && same_sql_server_page(&page.resource, &self.task.resource)
            && page.observed_address == Some(self.wait.address)
            && (row.before.request != PageWaitRequestState::SameStatement
                || page.request.statement_identity() == Some(self.wait.origin.statement_identity))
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
