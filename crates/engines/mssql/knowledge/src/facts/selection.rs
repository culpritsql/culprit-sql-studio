//! The selected native target fixes its dataset, question and original receipts.
//! The host supplies only the concrete dataset and record unions.
use super::MssqlFact;
use crate::{
    columnstore_rowgroups::ColumnstoreSelection,
    dataset::MssqlDataset,
    focused_recipe::{self, MssqlFocusedRecipeKind},
    operations::full_text_populations::FullTextSelection,
    request_work::page_waits::capture::can_be_asked,
};
use culprit_protocol::{
    CollectionSubject, DatasetFields,
    activity::{ActivityLock, ActivityRequestFocus, RequestPoint, RequestSession},
    collection_selection::{CollectionSelection, SelectionTarget},
};
use serde::Serialize;

mod operational;
mod scope;

impl<Request, Source, Row> MssqlFact<Request, Source, Row> {
    pub fn selection_recipe_kind<D: From<MssqlDataset> + PartialEq>(
        &self,
        dataset: DatasetFields<D>,
    ) -> Option<MssqlFocusedRecipeKind> {
        let kind = match self {
            Self::TableMemorySelection(_) => MssqlFocusedRecipeKind::TableMemory,
            Self::ColumnstoreRowgroupsSelection(_) => MssqlFocusedRecipeKind::ColumnstoreRowgroups,
            Self::FullTextPopulationsSelection(_) => MssqlFocusedRecipeKind::FullTextPopulations,
            Self::CacheEntryMemorySelection(_) => MssqlFocusedRecipeKind::CacheEntryMemory,
            Self::PageWaitTasksSelection { .. } => MssqlFocusedRecipeKind::PageWaitTasks,
            Self::PageWaitWritersSelection(_) => MssqlFocusedRecipeKind::PageWaitWriters,
            Self::PageTaskHoldersSelection(_) => MssqlFocusedRecipeKind::PageTaskHolders,
            _ => return None,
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
        match self {
            Self::BlockingStatementsScope { result } => result.focus.key().map(Some),
            Self::FocusedRequestMemoryScope { result } => result.focus.key().map(Some),
            Self::CacheEntryMemoryScope { focus } => focus.key().map(Some),
            Self::TableMemoryScope { target, .. } => target.key().map(Some),
            Self::ColumnstoreRowgroupsScope { target, .. } => target.key().map(Some),
            Self::FullTextPopulationsScope { target, .. } => target.key().map(Some),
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
            Self::CacheEntryMemoryScope { focus } => Some(focus.investigation_database_writable()),
            _ => None,
        }
    }
}
impl<D, N, L, Source, Row> SelectionTarget<D, RequestPoint<N, L>> for MssqlFact<RequestPoint<N, L>, Source, Row>
where
    D: From<MssqlDataset> + PartialEq,
    N: RequestSession,
    L: ActivityLock,
    RequestPoint<N, L>: Clone,
{
    type Recipe = MssqlFocusedRecipeKind;

    fn selection_recipe_kind(&self, dataset: DatasetFields<D>) -> Option<MssqlFocusedRecipeKind> {
        self.selection_recipe_kind(dataset)
    }

    fn is_valid_snapshot_selection(&self, subject: &CollectionSubject, dataset: DatasetFields<D>) -> bool {
        if *subject != CollectionSubject::Database || self.selection_recipe_kind(dataset).is_none() {
            return false;
        }
        match self {
            Self::TableMemorySelection(target) => crate::operations::table_memory::is_valid_target(target),
            Self::ColumnstoreRowgroupsSelection(target) => target.is_valid(),
            Self::FullTextPopulationsSelection(target) => target.is_valid(),
            Self::CacheEntryMemorySelection(focus) => focus.is_valid(),
            Self::PageWaitTasksSelection { activity, original_context, original_requests } => {
                activity.is_valid()
                    && can_be_asked(original_requests)
                    && original_context.target.engine() == crate::ID
                    && original_context.has_qualified_local_owner()
                    && original_context.target.database().is_some()
                    && original_context.database_writable.is_some()
            }
            Self::PageWaitWritersSelection(focus) => focus.is_valid(),
            Self::PageTaskHoldersSelection(focus) => focus.is_valid(),
            _ => false,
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

    fn selection_from_scope<Target, Focus, Execution>(
        &self,
        wrap: impl FnOnce(Self) -> Target,
    ) -> Option<CollectionSelection<D, RequestPoint<N, L>, Target, Focus, Execution>>
    where
        Self: Sized,
    {
        match self {
            Self::MssqlManagedInstanceResourcesScope(history) => {
                Some(CollectionSelection::ResourceHistory { from: history.from.clone(), until: history.until.clone() })
            }
            Self::MssqlReadableResources(history) => Some(CollectionSelection::ResourceHistory {
                from: history.history.from.clone(),
                until: history.history.until.clone(),
            }),
            Self::MssqlPoolSettingsScope { .. } => Some(CollectionSelection::source_snapshot(
                DatasetFields::Settings,
                crate::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
            )),
            Self::FocusedRequestMemoryScope { result } => Some(CollectionSelection::focused_request_snapshot(
                DatasetFields::Native(D::from(MssqlDataset::CurrentRequestMemory)),
                Box::new(result.focus.clone()),
            )),
            Self::TableMemoryScope { target, .. } => Some(CollectionSelection::target_snapshot(
                DatasetFields::Native(D::from(MssqlDataset::TableMemory)),
                wrap(Self::TableMemorySelection(target.clone())),
            )),
            Self::FullTextPopulationsScope { target, .. } => Some(CollectionSelection::target_snapshot(
                DatasetFields::Native(D::from(MssqlDataset::FullTextPopulations)),
                wrap(Self::FullTextPopulationsSelection(target.clone())),
            )),
            Self::ColumnstoreRowgroupsScope { target, .. } => Some(CollectionSelection::target_snapshot(
                DatasetFields::Native(D::from(MssqlDataset::ColumnstoreRowgroups)),
                wrap(Self::ColumnstoreRowgroupsSelection(target.clone())),
            )),
            Self::CacheEntryMemoryScope { focus } => Some(CollectionSelection::target_snapshot(
                DatasetFields::Native(D::from(MssqlDataset::CacheEntryMemory)),
                wrap(Self::CacheEntryMemorySelection(focus.clone())),
            )),
            Self::PageWaitWritersScope { focus, .. } => Some(CollectionSelection::target_snapshot(
                DatasetFields::Native(D::from(MssqlDataset::PageWaitWriters)),
                wrap(Self::PageWaitWritersSelection(focus.clone())),
            )),
            Self::PageTaskHoldersScope { focus, .. } => Some(CollectionSelection::target_snapshot(
                DatasetFields::Native(D::from(MssqlDataset::PageTaskHolders)),
                wrap(Self::PageTaskHoldersSelection(focus.clone())),
            )),
            _ => None,
        }
    }
}
