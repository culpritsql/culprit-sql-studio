//! Bind the engine’s selection builders to the application collection types.
use crate::mssql::telemetry::{
    ActivityRequestMemoryFocusResult, CollectionSelection, SourceObservation, StateSnapshotDescription,
};

pub fn resource_pool_settings_selection() -> CollectionSelection {
    culprit_mssql::selections::resource_pool_settings_selection()
}

pub fn focused_request_memory(
    snapshot: StateSnapshotDescription,
    result: impl Into<Box<ActivityRequestMemoryFocusResult>>,
) -> SourceObservation {
    culprit_mssql::selections::focused_request_memory(snapshot, result)
}

#[cfg(test)]
pub(super) use focused::*;

#[cfg(test)]
mod focused {
    use crate::mssql::telemetry::{CollectionSelection, PageTaskHolderFocus, PageWaitWriterFocus};
    use crate::mssql::telemetry::{RecipeSelector, SnapshotDataset, TelemetryCollection};
    use culprit_mssql::reads::SelectedRead;
    use culprit_mssql::resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE;
    use culprit_mssql::{plan_cache::memory::CacheEntryMemoryFocus, request_work::page_waits::capture::AskedRequests};
    use culprit_mssql_portable::reports::{
        columnstore::MssqlColumnstoreTarget, full_text::MssqlFullTextPopulationTarget,
    };
    use culprit_protocol::{DiagnosticCaptureRef, NativeReadContext};

    /// Asks a selected read about its object.
    pub fn about<R: SelectedRead>(target: R::Target) -> CollectionSelection {
        culprit_mssql::selections::about::<R, _, _, _, _, _>(target)
    }

    pub fn columnstore_rowgroups_selection(target: impl Into<Box<MssqlColumnstoreTarget>>) -> CollectionSelection {
        culprit_mssql::selections::columnstore_rowgroups_selection(target)
    }

    pub fn full_text_populations_selection(
        target: impl Into<Box<MssqlFullTextPopulationTarget>>,
    ) -> CollectionSelection {
        culprit_mssql::selections::full_text_populations_selection(target)
    }

    pub fn cache_entry_memory_selection(focus: impl Into<Box<CacheEntryMemoryFocus>>) -> CollectionSelection {
        culprit_mssql::selections::cache_entry_memory_selection(focus)
    }

    pub fn page_wait_tasks_selection(
        activity: DiagnosticCaptureRef,
        original_context: impl Into<Box<NativeReadContext>>,
        original_requests: AskedRequests,
    ) -> CollectionSelection {
        culprit_mssql::selections::page_wait_tasks_selection(activity, original_context, original_requests)
    }

    pub fn page_wait_writers_selection(focus: impl Into<Box<PageWaitWriterFocus>>) -> CollectionSelection {
        culprit_mssql::selections::page_wait_writers_selection(focus)
    }

    pub fn page_task_holders_selection(focus: impl Into<Box<PageTaskHolderFocus>>) -> CollectionSelection {
        culprit_mssql::selections::page_task_holders_selection(focus)
    }
    pub const fn resource_pool_settings_selector() -> RecipeSelector {
        RecipeSelector::source(TelemetryCollection::Snapshot(SnapshotDataset::Settings), MSSQL_POOL_SETTINGS_SOURCE)
    }
}
