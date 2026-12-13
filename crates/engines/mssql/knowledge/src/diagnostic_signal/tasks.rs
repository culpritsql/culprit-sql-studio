//! One task point keeps the coordinator's activity authority and the independent page receipt.
use super::MssqlDiagnosticSignal;
use crate::request_work::page_waits::focus::holders::PageTaskHolderFocus;
use culprit_protocol::{
    DiagnosticEvidenceRef,
    activity::{ACTIVITY_SESSIONS_SOURCE, ActivityLock, RequestPoint, RequestSession},
    diagnostic_scope::DiagnosticScope,
};

#[derive(Clone, Copy)]
pub struct TaskPoint<'a> {
    pub parent: &'a DiagnosticEvidenceRef,
    pub page: &'a DiagnosticEvidenceRef,
    pub observed_at: &'a str,
}

impl TaskPoint<'_> {
    pub fn belongs_to<Source>(&self, scope: &DiagnosticScope<Source>) -> bool {
        self.parent.source_scope_id != self.page.source_scope_id
            && scope.native_epoch.is_some()
            && scope.source == ACTIVITY_SESSIONS_SOURCE
            && crate::page_wait_blocking::owns_task_population(&scope.target, &scope.partition, scope.measurement_scope)
    }
}

impl MssqlDiagnosticSignal {
    pub fn task_point(&self) -> Option<TaskPoint<'_>> {
        let Self::PageTaskWait { parent, page, task, .. } = self else { return None };
        Some(TaskPoint { parent, page, observed_at: &task.observed_at })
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
            statement_identity: original.statement_identity.clone(),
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
        let Self::PageTaskWait { key, statement_identity, parent, page, task, database_writable } = self else {
            return false;
        };
        let original = &focus.participant;
        focus.is_valid()
            && key == &original.original.key
            && statement_identity == &original.statement_identity
            && parent.as_ref() == &original.parent
            && page.as_ref() == &focus.page
            && task.as_ref() == &focus.task
            && Some(*database_writable) == original.database_writable
            && scope.source == original.source
            && scope.native_epoch.as_deref() == Some(original.epoch.as_str())
            && scope.partition == original.partition
            && scope.target == original.target
    }
}
