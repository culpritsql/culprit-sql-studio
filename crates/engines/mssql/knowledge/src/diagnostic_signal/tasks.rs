//! One task point keeps the coordinator's activity authority and the independent page receipt.
use super::MssqlDiagnosticSignal;
use crate::focused_recipe::missing_right;
use crate::request_work::page_waits::{
    MssqlPageTaskWait, PageWaitObservation,
    focus::{
        PageCapture,
        holders::{PageTaskHolderFocus, matches_task_origin},
    },
};
use culprit_model::{ActivityKey, NativeIdentity, ObservationBounds, i18n::Message};
use culprit_mssql_portable::capture::MssqlFocusedRecipeKind;
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{ACTIVITY_SESSIONS_SOURCE, ActivityFocusSource, ActivityLock, RequestPoint, RequestSession},
    collector_fleet::DiagnosticAnalysisIssue,
    diagnostic_scope::DiagnosticScope,
};

#[derive(Clone, Copy)]
pub struct TaskPoint<'a> {
    pub parent: &'a DiagnosticEvidenceRef,
    pub page: &'a DiagnosticEvidenceRef,
    pub task: &'a MssqlPageTaskWait,
    actor: &'a ActivityKey,
    statement: &'a NativeIdentity,
    database_writable: bool,
}

impl TaskPoint<'_> {
    pub fn observed_at(&self) -> &str {
        &self.task.observed_at
    }

    /// The coordinator can be waiting on something else. Its statement token and
    /// observed database role still have to match the task's original request.
    pub fn matches_parent<Source, N, L>(
        &self,
        scope: &DiagnosticScope<Source>,
        source: &impl ActivityFocusSource,
        request: &RequestPoint<N, L>,
    ) -> bool {
        let Some(activity) = source.original_activity() else { return false };
        let (target, partition) = source.target_partition();
        scope.target.same_resource(target)
            && scope.partition == *partition
            && scope.source == activity.source
            && scope.native_epoch == activity.snapshot.epoch
            && activity.scope_id == self.parent.source_scope_id
            && activity.snapshot.database_writable == Some(self.database_writable)
            && ObservationBounds::new(&activity.snapshot.at, self.observed_at()).is_some()
            && &request.key == self.actor
            && request.statement_identity.as_ref() == Some(self.statement)
    }

    pub fn matches_page<Source, N, L>(
        &self,
        scope: &DiagnosticScope<Source>,
        source: &impl PageCapture<RequestPoint<N, L>>,
        row: &PageWaitObservation<RequestPoint<N, L>>,
    ) -> bool {
        source.target_partition() == (&scope.target, &scope.partition)
            && source.contains_page(row, self.page)
            && matches_task_origin(source, self.parent, Some(self.database_writable))
            && &row.request.key == self.actor
            && row.statement_identity.as_ref() == Some(self.statement)
            && row.task_wait.as_ref() == Some(self.task)
    }

    /// What the login lacks, if that is why nobody could tell who holds the page.
    pub fn missing_right(&self, issue: Option<&DiagnosticAnalysisIssue>) -> Option<Message> {
        let right = || missing_right(MssqlFocusedRecipeKind::PageTaskHolders);
        issue.filter(|issue| issue.lacks_permission()).and_then(|_| right())
    }

    pub fn belongs_to<Source>(&self, scope: &DiagnosticScope<Source>) -> bool {
        scope.native_epoch.is_some()
            && scope.source == ACTIVITY_SESSIONS_SOURCE
            && crate::page_wait_blocking::owns_task_population(&scope.target, &scope.partition, scope.measurement_scope)
    }
}

impl MssqlDiagnosticSignal {
    pub fn task_point(&self) -> Option<TaskPoint<'_>> {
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
        if !focus.is_valid() {
            return None;
        }
        let original = &focus.participant;
        Some(Self::PageTaskWait {
            key: original.original.key.clone(),
            statement_identity: original.statement_identity.clone()?,
            parent: Box::new(original.parent.clone()),
            page: Box::new(focus.page.clone()),
            task: Box::new(focus.task.clone()),
            database_writable: original.database_writable?,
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
            && Some(point.database_writable) == original.database_writable
            && scope.source == original.source
            && scope.native_epoch.as_deref() == Some(original.epoch.as_str())
            && scope.partition == original.partition
            && scope.target == original.target
    }
}
