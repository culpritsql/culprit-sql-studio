//! One task point keeps the coordinator's activity authority and the independent page receipt.
use super::MssqlDiagnosticSignal;
use crate::focused_recipe::missing_right;
use crate::request_work::page_waits::{
    MssqlPageTaskWait, PageWaitObservation,
    focus::{
        PageCapture,
        holders::{PageTaskHolderFocus, matches_task_origin},
        plan::coordinator,
    },
};
use culprit_model::{ActivityKey, NativeIdentity, ObservationBounds, Result, i18n::Message};
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{
        ACTIVITY_SESSIONS_SOURCE, ActivityFocusSource, ActivityFrameEvidence, ActivityLock, ActivityRequestFocus,
        RequestPoint, RequestSession,
    },
    diagnostic_revision::FocusPlan,
    diagnostic_scope::DiagnosticScope,
    own_focus::SeenByRead,
};

#[derive(Clone, Copy)]
pub(crate) struct TaskPoint<'a> {
    pub parent: &'a DiagnosticEvidenceRef,
    pub page: &'a DiagnosticEvidenceRef,
    pub task: &'a MssqlPageTaskWait,
    actor: &'a ActivityKey,
    statement: &'a NativeIdentity,
    /// `None` for a wait that a poll of a whole server saw.
    database_writable: Option<bool>,
}

impl<'a> TaskPoint<'a> {
    pub fn observed_at(&self) -> &str {
        &self.task.observed_at
    }

    pub fn seen_by_read(&self) -> SeenByRead<'a> {
        SeenByRead {
            request: self.parent,
            row: self.page,
            key: self.actor,
            waited: self.task.wait_duration_ms,
            observed_at: &self.task.observed_at,
        }
    }

    /// The coordinator can be waiting on something else. Its statement token and observed database role still have to match
    /// the task's original request. A poll that lost other rows can show that too.
    pub(crate) fn is_shown_by_poll<Source: ActivityFocusSource, N: RequestSession, L: ActivityLock>(
        &self,
        poll: &ActivityFrameEvidence<'_, RequestPoint<N, L>, Source>,
    ) -> bool {
        let native = poll.native();
        poll.row(self.actor).is_some_and(|seen| {
            seen.reference == Some(self.parent) && seen.observation.statement_identity.as_ref() == Some(self.statement)
        }) && native.database_writable == self.database_writable
            && ObservationBounds::new(&native.at, self.observed_at()).is_some()
    }

    pub(crate) fn is_shown_by_page<N: RequestSession, L: ActivityLock>(
        &self,
        source: &impl PageCapture<RequestPoint<N, L>>,
        page: &PageWaitObservation<RequestPoint<N, L>>,
        reference: &DiagnosticEvidenceRef,
    ) -> bool {
        reference == self.page
            && source.contains_page(page, reference)
            && matches_task_origin(source, self.parent, self.database_writable)
            && &page.request.key == self.actor
            && page.waiting_statement() == Some(self.statement)
            && page.task_wait.as_ref() == Some(self.task)
    }

    /// What the login needs before anybody can tell who holds the page.
    pub(crate) fn missing_right(&self) -> Option<Message> {
        missing_right(MssqlFocusedRecipeKind::PageTaskHolders)
    }

    pub fn belongs_to<Source>(&self, scope: &DiagnosticScope<Source>) -> bool {
        scope.native_epoch.is_some()
            && scope.source == ACTIVITY_SESSIONS_SOURCE
            && crate::page_wait_blocking::owns_task_population(&scope.target, &scope.partition, scope.measurement_scope)
    }
}

impl MssqlDiagnosticSignal {
    pub(crate) fn task_point(&self) -> Option<TaskPoint<'_>> {
        let Self::PageTaskWait { key, statement_identity, parent, page, task, database_writable } = self else {
            return None;
        };
        Some(TaskPoint {
            parent,
            page,
            task,
            actor: key,
            statement: statement_identity,
            database_writable: *database_writable,
        })
    }

    pub fn from_task<N: RequestSession, L: ActivityLock>(
        focus: &PageTaskHolderFocus<RequestPoint<N, L>>,
    ) -> Option<Self> {
        focus.is_valid().then(|| Self::of_task(&focus.participant, &focus.page, &focus.task)).flatten()
    }

    /// The wait of a task is a fact, also when the login may not see its page and nobody can ask for the holder.
    pub fn from_page<N: RequestSession, L: ActivityLock>(
        source: &impl PageCapture<RequestPoint<N, L>>,
        page: &PageWaitObservation<RequestPoint<N, L>>,
        reference: &DiagnosticEvidenceRef,
        frame: &ActivityFrameEvidence<'_, RequestPoint<N, L>, impl ActivityFocusSource>,
    ) -> Result<Option<Self>>
    where
        RequestPoint<N, L>: Clone + PartialEq,
    {
        let known = page.hides_task_page() || page.supports_task_holders(source.target_partition().0);
        let Some(task) = page.task_wait.as_ref().filter(|_| known) else { return Ok(None) };
        let FocusPlan::Ready(participant) = coordinator(source, page, frame)? else { return Ok(None) };
        Ok(Self::of_task(&participant, reference, task))
    }

    fn of_task<N, L>(
        original: &ActivityRequestFocus<RequestPoint<N, L>>,
        page: &DiagnosticEvidenceRef,
        task: &MssqlPageTaskWait,
    ) -> Option<Self> {
        Some(Self::PageTaskWait {
            key: original.original.key.clone(),
            statement_identity: original.statement_identity.clone()?,
            parent: Box::new(original.parent.clone()),
            page: Box::new(page.clone()),
            task: Box::new(task.clone()),
            database_writable: original.database_writable,
        })
    }

    pub fn matches_task<Source, N: RequestSession, L: ActivityLock>(
        &self,
        scope: &DiagnosticScope<Source>,
        focus: &PageTaskHolderFocus<RequestPoint<N, L>>,
    ) -> bool {
        let Some(point) = self.task_point() else { return false };
        let original = &focus.participant;
        focus.is_valid()
            && point.actor == &original.original.key
            && Some(point.statement) == original.statement_identity.as_ref()
            && point.parent == &original.parent
            && point.page == &focus.page
            && point.task == &focus.task
            && point.database_writable == original.database_writable
            && scope.source == original.source
            && scope.native_epoch == original.epoch
            && scope.partition == original.partition
            && scope.target == original.target
    }
}
