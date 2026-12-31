//! The selected native target fixes its dataset, question and original receipts.
//! The host supplies only the concrete dataset and record unions.
use super::MssqlFact;
use crate::{
    dataset::MssqlDataset,
    focused_recipe::{self, MssqlFocusedRecipeKind},
    request_work::page_waits::capture::can_be_asked,
};
use culprit_protocol::{
    CollectionSubject, DatasetFields,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    collection_selection::SelectionTarget,
};
use serde::Serialize;

mod operational;
mod scope;

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    /// Somebody can ask a whole server for the tasks of everybody in a poll, and for who holds the page of one of them.
    /// Every other selection names something in one database.
    fn can_be_asked_of(&self, subject: &CollectionSubject) -> bool {
        match self {
            Self::PageWaitTasksSelection { original_context, .. } => subject.is_where(&original_context.target),
            Self::PageTaskHoldersSelection(focus) => subject.is_where(&focus.participant.target),
            _ => *subject == CollectionSubject::Database,
        }
    }

    pub fn selection_recipe_kind<D: From<MssqlDataset> + PartialEq>(
        &self,
        dataset: DatasetFields<D>,
    ) -> Option<MssqlFocusedRecipeKind> {
        let kind = match self {
            Self::CacheEntryMemorySelection(_) => MssqlFocusedRecipeKind::CacheEntryMemory,
            Self::PageWaitTasksSelection { .. } => MssqlFocusedRecipeKind::PageWaitTasks,
            Self::PageWaitWritersSelection(_) => MssqlFocusedRecipeKind::PageWaitWriters,
            Self::PageTaskHoldersSelection(_) => MssqlFocusedRecipeKind::PageTaskHolders,
            _ => self.read_selection()?.0,
        };
        (dataset == DatasetFields::Native(focused_recipe::rules(kind).dataset.into())).then_some(kind)
    }

    pub fn scope_activity_focus(&self) -> Option<&ActivityRequestFocus<Request>> {
        match self {
            Self::BlockingStatementsScope { result } => Some(&result.focus),
            Self::FocusedRequestMemoryScope { result } => Some(&result.focus),
            Self::FocusedPageWaitScope { result } => Some(&result.focus.participant),
            Self::PageWaitWritersScope { focus, .. } => Some(&focus.waiter.participant),
            Self::PageTaskHoldersScope { focus, .. } => Some(&focus.participant),
            Self::FocusedCompilationAdmissionScope { result } => Some(&result.focus),
            _ => None,
        }
    }
}

impl<N: RequestSession, L: ActivityLock, Source, Row> MssqlFact<RequestPoint<N, L>, Source, Row> {
    pub fn scope_focus_key(&self) -> culprit_model::Result<Option<String>>
    where
        RequestPoint<N, L>: Serialize,
    {
        if let Some(scope) = self.read_scope() {
            return scope.target_key().map(Some);
        }
        match self {
            Self::BlockingStatementsScope { result } => result.focus.key().map(Some),
            Self::FocusedRequestMemoryScope { result } => result.focus.key().map(Some),
            Self::CacheEntryMemoryScope { focus } => focus.key().map(Some),
            Self::FocusedPageWaitScope { result } => result.focus.key().map(Some),
            Self::PageWaitWritersScope { focus, .. } => focus.key().map(Some),
            Self::PageTaskHoldersScope { focus, .. } => focus.key().map(Some),
            Self::FocusedCompilationAdmissionScope { result } => result.focus.key().map(Some),
            Self::PageWaitTargetsScope { original_activity: Some(activity), .. } => {
                crate::request_work::page_waits::task_population_focus_key(activity).map(Some)
            }
            _ => Ok(None),
        }
    }

    pub fn investigation_database_writable(&self, is_shared_target: bool) -> Option<Option<bool>> {
        match self {
            Self::BlockingStatementsScope { result } => Some(result.focus.database_writable),
            Self::FocusedRequestMemoryScope { result } => Some(result.focus.database_writable),
            Self::FocusedPageWaitScope { result } => crate::request_work::page_waits::investigation_database_writable(
                is_shared_target,
                result.focus.participant().database_writable,
            ),
            Self::FocusedCompilationAdmissionScope { result } => {
                crate::request_work::compiler::investigation_database_writable(
                    is_shared_target,
                    result.focus.database_writable,
                )
            }
            Self::CacheEntryMemoryScope { focus } => Some(focus.context.database_writable),
            _ => None,
        }
    }
}
impl<D, N, L, Source, Row> SelectionTarget<D, RequestPoint<N, L>> for MssqlFact<RequestPoint<N, L>, Source, Row>
where
    D: From<MssqlDataset> + PartialEq,
    N: RequestSession,
    L: ActivityLock,
{
    type Recipe = MssqlFocusedRecipeKind;

    fn selection_recipe_kind(&self, dataset: DatasetFields<D>) -> Option<MssqlFocusedRecipeKind> {
        self.selection_recipe_kind(dataset)
    }

    fn is_valid_snapshot_selection(&self, subject: &CollectionSubject, dataset: DatasetFields<D>) -> bool {
        if !self.can_be_asked_of(subject) || self.selection_recipe_kind(dataset).is_none() {
            return false;
        }
        match self {
            Self::CacheEntryMemorySelection(focus) => focus.is_valid(),
            Self::PageWaitTasksSelection { activity, original_context, original_requests } => {
                activity.is_valid()
                    && can_be_asked(original_requests)
                    && original_context.target.engine() == crate::ID
                    && original_context.has_qualified_local_owner()
                    && original_context.missing_part().is_none()
            }
            Self::PageWaitWritersSelection(focus) => focus.is_valid(),
            Self::PageTaskHoldersSelection(focus) => focus.is_valid(),
            _ => self.read_selection().is_some_and(|(_, can_be_asked)| can_be_asked),
        }
    }

    fn selection_activity_focus(&self) -> Option<&ActivityRequestFocus<RequestPoint<N, L>>> {
        match self {
            Self::PageWaitWritersSelection(focus) => Some(&focus.waiter.participant),
            Self::PageTaskHoldersSelection(focus) => Some(&focus.participant),
            _ => None,
        }
    }

    fn selection_requires_authenticated_parent(&self) -> bool {
        matches!(
            self,
            Self::PageWaitTasksSelection { .. } | Self::PageWaitWritersSelection(_) | Self::PageTaskHoldersSelection(_)
        )
    }
}
