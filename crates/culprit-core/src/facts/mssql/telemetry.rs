//! SQL Server telemetry capture scope, selection target, and row-admission helpers.

use crate::telemetry::NativeDataset;

use culprit_mssql::{
    plan_cache::memory::CacheEntryMemoryFocus, request_work::page_waits::capture::AskedRequests,
    resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
};

use culprit_mssql_portable::reports::{columnstore::MssqlColumnstoreTarget, full_text::MssqlFullTextPopulationTarget};

use culprit_mssql_portable::capture::MssqlDataset;

use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{DiagnosticCaptureRef, NativeReadContext};

use super::MssqlFact;
use crate::telemetry::*;

impl From<culprit_mssql::query_store::fragment::QueryStoreFragment> for TelemetryRecord {
    fn from(fragment: culprit_mssql::query_store::fragment::QueryStoreFragment) -> Self {
        use culprit_mssql::query_store::fragment::QueryStoreFragment;
        match fragment {
            QueryStoreFragment::QueryRuntime(row) => Self::QueryRuntime(row),
            QueryStoreFragment::QueryWaits(row) => Self::QueryWaits(row),
        }
    }
}

pub fn table_memory_selection(target: impl Into<Box<MssqlObjectIdentity>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::TableMemory)),
        MssqlFact::TableMemorySelection(target.into()),
    )
}

pub fn columnstore_rowgroups_selection(target: impl Into<Box<MssqlColumnstoreTarget>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::ColumnstoreRowgroups)),
        MssqlFact::ColumnstoreRowgroupsSelection(target.into()),
    )
}

pub fn full_text_populations_selection(target: impl Into<Box<MssqlFullTextPopulationTarget>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::FullTextPopulations)),
        MssqlFact::FullTextPopulationsSelection(target.into()),
    )
}

pub fn cache_entry_memory_selection(focus: impl Into<Box<CacheEntryMemoryFocus>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::CacheEntryMemory)),
        MssqlFact::CacheEntryMemorySelection(focus.into()),
    )
}

pub fn page_wait_tasks_selection(
    activity: DiagnosticCaptureRef,
    original_context: impl Into<Box<NativeReadContext>>,
    original_requests: AskedRequests,
) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitTargets)),
        MssqlFact::PageWaitTasksSelection { activity, original_context: original_context.into(), original_requests },
    )
}

pub fn page_wait_writers_selection(focus: impl Into<Box<PageWaitWriterFocus>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageWaitWriters)),
        MssqlFact::PageWaitWritersSelection(focus.into()),
    )
}

pub fn page_task_holders_selection(focus: impl Into<Box<PageTaskHolderFocus>>) -> CollectionSelection {
    CollectionSelection::target_snapshot(
        SnapshotDataset::Native(NativeDataset::Mssql(MssqlDataset::PageTaskHolders)),
        MssqlFact::PageTaskHoldersSelection(focus.into()),
    )
}

pub fn resource_pool_settings_selection() -> CollectionSelection {
    CollectionSelection::source_snapshot(SnapshotDataset::Settings, MSSQL_POOL_SETTINGS_SOURCE)
}

pub const fn resource_pool_settings_selector() -> RecipeSelector {
    RecipeSelector::source(TelemetryCollection::Snapshot(SnapshotDataset::Settings), MSSQL_POOL_SETTINGS_SOURCE)
}
