//! SQL Server telemetry capture scope and selection-target constructors.

use crate::{
    columnstore_rowgroups::MssqlColumnstoreTarget,
    dataset::MssqlDataset,
    facts::MssqlFact,
    operations::full_text_populations::MssqlFullTextPopulationTarget,
    plan_cache::memory::CacheEntryMemoryFocus,
    request_work::{
        memory::focused::ActivityRequestMemoryFocusResult,
        page_waits::{
            capture::AskedRequests,
            focus::{holders::PageTaskHolderFocus, writers::PageWaitWriterFocus},
        },
    },
    resources::pool::settings::MSSQL_POOL_SETTINGS_SOURCE,
};
use culprit_mssql_portable::plan::MssqlObjectIdentity;
use culprit_protocol::{
    DatasetFields, DiagnosticCaptureRef, NativeReadContext, StateSnapshotDescription,
    collection_selection::CollectionSelection, own_rows::Holds, source_observation::SourceObservation,
};

/// Construct SQL Server selection and scope facts inside any host fact union that holds [`MssqlFact`].
pub trait MssqlSelectionEnvelope<Request> {
    fn table_memory_selection(target: Box<MssqlObjectIdentity>) -> Self;
    fn columnstore_rowgroups_selection(target: Box<MssqlColumnstoreTarget>) -> Self;
    fn full_text_populations_selection(target: Box<MssqlFullTextPopulationTarget>) -> Self;
    fn cache_entry_memory_selection(focus: Box<CacheEntryMemoryFocus>) -> Self;
    fn page_wait_tasks_selection(
        activity: DiagnosticCaptureRef,
        original_context: Box<NativeReadContext>,
        original_requests: AskedRequests,
    ) -> Self;
    fn page_wait_writers_selection(focus: Box<PageWaitWriterFocus<Request>>) -> Self;
    fn page_task_holders_selection(focus: Box<PageTaskHolderFocus<Request>>) -> Self;
    fn focused_request_memory_scope(result: Box<ActivityRequestMemoryFocusResult<Request>>) -> Self;
}

impl<Request, Source, Row> MssqlSelectionEnvelope<Request> for MssqlFact<Request, Source, Row> {
    fn table_memory_selection(target: Box<MssqlObjectIdentity>) -> Self {
        Self::TableMemorySelection(target)
    }

    fn columnstore_rowgroups_selection(target: Box<MssqlColumnstoreTarget>) -> Self {
        Self::ColumnstoreRowgroupsSelection(target)
    }

    fn full_text_populations_selection(target: Box<MssqlFullTextPopulationTarget>) -> Self {
        Self::FullTextPopulationsSelection(target)
    }

    fn cache_entry_memory_selection(focus: Box<CacheEntryMemoryFocus>) -> Self {
        Self::CacheEntryMemorySelection(focus)
    }

    fn page_wait_tasks_selection(
        activity: DiagnosticCaptureRef,
        original_context: Box<NativeReadContext>,
        original_requests: AskedRequests,
    ) -> Self {
        Self::PageWaitTasksSelection { activity, original_context, original_requests }
    }

    fn page_wait_writers_selection(focus: Box<PageWaitWriterFocus<Request>>) -> Self {
        Self::PageWaitWritersSelection(focus)
    }

    fn page_task_holders_selection(focus: Box<PageTaskHolderFocus<Request>>) -> Self {
        Self::PageTaskHoldersSelection(focus)
    }

    fn focused_request_memory_scope(result: Box<ActivityRequestMemoryFocusResult<Request>>) -> Self {
        Self::FocusedRequestMemoryScope { result }
    }
}

pub fn table_memory_selection<D, Request, Target, Focus, Execution>(
    target: impl Into<Box<MssqlObjectIdentity>>,
) -> CollectionSelection<D, Request, Target, Focus, Execution>
where
    D: From<MssqlDataset>,
    Target: Holds<MssqlFact<(), (), ()>>,
    Target::Own: MssqlSelectionEnvelope<Request>,
    Target: From<Target::Own>,
{
    CollectionSelection::target_snapshot(
        DatasetFields::Native(MssqlDataset::TableMemory.into()),
        Target::Own::table_memory_selection(target.into()),
    )
}

pub fn columnstore_rowgroups_selection<D, Request, Target, Focus, Execution>(
    target: impl Into<Box<MssqlColumnstoreTarget>>,
) -> CollectionSelection<D, Request, Target, Focus, Execution>
where
    D: From<MssqlDataset>,
    Target: Holds<MssqlFact<(), (), ()>>,
    Target::Own: MssqlSelectionEnvelope<Request>,
    Target: From<Target::Own>,
{
    CollectionSelection::target_snapshot(
        DatasetFields::Native(MssqlDataset::ColumnstoreRowgroups.into()),
        Target::Own::columnstore_rowgroups_selection(target.into()),
    )
}

pub fn full_text_populations_selection<D, Request, Target, Focus, Execution>(
    target: impl Into<Box<MssqlFullTextPopulationTarget>>,
) -> CollectionSelection<D, Request, Target, Focus, Execution>
where
    D: From<MssqlDataset>,
    Target: Holds<MssqlFact<(), (), ()>>,
    Target::Own: MssqlSelectionEnvelope<Request>,
    Target: From<Target::Own>,
{
    CollectionSelection::target_snapshot(
        DatasetFields::Native(MssqlDataset::FullTextPopulations.into()),
        Target::Own::full_text_populations_selection(target.into()),
    )
}

pub fn cache_entry_memory_selection<D, Request, Target, Focus, Execution>(
    focus: impl Into<Box<CacheEntryMemoryFocus>>,
) -> CollectionSelection<D, Request, Target, Focus, Execution>
where
    D: From<MssqlDataset>,
    Target: Holds<MssqlFact<(), (), ()>>,
    Target::Own: MssqlSelectionEnvelope<Request>,
    Target: From<Target::Own>,
{
    CollectionSelection::target_snapshot(
        DatasetFields::Native(MssqlDataset::CacheEntryMemory.into()),
        Target::Own::cache_entry_memory_selection(focus.into()),
    )
}

pub fn page_wait_tasks_selection<D, Request, Target, Focus, Execution>(
    activity: DiagnosticCaptureRef,
    original_context: impl Into<Box<NativeReadContext>>,
    original_requests: AskedRequests,
) -> CollectionSelection<D, Request, Target, Focus, Execution>
where
    D: From<MssqlDataset>,
    Target: Holds<MssqlFact<(), (), ()>>,
    Target::Own: MssqlSelectionEnvelope<Request>,
    Target: From<Target::Own>,
{
    CollectionSelection::target_snapshot(
        DatasetFields::Native(MssqlDataset::PageWaitTargets.into()),
        Target::Own::page_wait_tasks_selection(activity, original_context.into(), original_requests),
    )
}

pub fn page_wait_writers_selection<D, Request, Target, Focus, Execution>(
    focus: impl Into<Box<PageWaitWriterFocus<Request>>>,
) -> CollectionSelection<D, Request, Target, Focus, Execution>
where
    D: From<MssqlDataset>,
    Target: Holds<MssqlFact<(), (), ()>>,
    Target::Own: MssqlSelectionEnvelope<Request>,
    Target: From<Target::Own>,
{
    CollectionSelection::target_snapshot(
        DatasetFields::Native(MssqlDataset::PageWaitWriters.into()),
        Target::Own::page_wait_writers_selection(focus.into()),
    )
}

pub fn page_task_holders_selection<D, Request, Target, Focus, Execution>(
    focus: impl Into<Box<PageTaskHolderFocus<Request>>>,
) -> CollectionSelection<D, Request, Target, Focus, Execution>
where
    D: From<MssqlDataset>,
    Target: Holds<MssqlFact<(), (), ()>>,
    Target::Own: MssqlSelectionEnvelope<Request>,
    Target: From<Target::Own>,
{
    CollectionSelection::target_snapshot(
        DatasetFields::Native(MssqlDataset::PageTaskHolders.into()),
        Target::Own::page_task_holders_selection(focus.into()),
    )
}

pub fn resource_pool_settings_selection<D, Request, Target, Focus, Execution>()
-> CollectionSelection<D, Request, Target, Focus, Execution> {
    CollectionSelection::source_snapshot(DatasetFields::Settings, MSSQL_POOL_SETTINGS_SOURCE)
}

pub fn focused_request_memory<D, Settings, RequestHeader, Blocking, Scope, Fact, Request>(
    snapshot: StateSnapshotDescription<DatasetFields<D>>,
    result: impl Into<Box<ActivityRequestMemoryFocusResult<Request>>>,
) -> SourceObservation<DatasetFields<D>, Settings, RequestHeader, Blocking, Scope, Fact>
where
    Fact: Holds<MssqlFact<(), (), ()>>,
    Fact::Own: MssqlSelectionEnvelope<Request>,
    Fact: From<Fact::Own>,
{
    SourceObservation::engine_snapshot(snapshot, Fact::Own::focused_request_memory_scope(result.into()))
}
