//! Native collection adapters over bounded statistics readers and stable parameterized queries.
use culprit_mssql_knowledge::dataset::MssqlDataset;
mod backup_history;
mod blocking;
mod cache_entry_memory;
pub use cache_entry_memory::CacheEntryCapture;
pub(crate) use cache_entry_memory::open as open_cache_entry;
mod cached_definitions;
mod cached_runtime;
mod change_capture;
pub use change_capture::ChangeCapture;
pub(crate) use change_capture::open as open_change_capture;
mod check_constraints;
mod cleanup;
mod database_observation;
mod processor_capture;
pub use processor_capture::ProcessorCapture;
pub(crate) use processor_capture::open as open_processor_capture;
mod local_point;
pub use local_point::LocalPointCapture;
pub(crate) use local_point::open as open_local_point;
mod settings;
pub use settings::SettingsCapture;
pub(crate) use settings::open as open_settings;
mod pool_settings;
pub use pool_settings::PoolSettingsCapture;
pub(crate) use pool_settings::open as open_pool_settings;
mod missing_indexes;
mod native_clock;
pub use missing_indexes::MissingIndexCapture;
pub(crate) use missing_indexes::open as open_missing_indexes;
const MAX_BUFFERED_FAMILY_ROWS: usize = 10_000;
mod query_plan;
pub use cleanup::CleanupCapture;
pub(crate) use cleanup::open as open_cleanup;
pub use query_plan::QueryPlanCapture;
pub(crate) use query_plan::open as open_query_plan;
mod columns;
mod columnstore_rowgroups;
pub use columnstore_rowgroups::ColumnstoreCapture;
pub(crate) use columnstore_rowgroups::open as open_columnstore;
mod compilation;
mod compiler_admission;
pub use compiler_admission::CompilerCapture;
pub(crate) use compiler_admission::open as open_compiler;
mod current_execution_profile;
pub use current_execution_profile::ExecutionProfileCapture;
pub(crate) use current_execution_profile::open as open_execution_profile;
mod current_request_work;
pub use current_request_work::CurrentWorkCapture;
pub(crate) use current_request_work::open as open_current_work;
mod full_text_populations;
pub use full_text_populations::FullTextPopulationCapture;
pub(crate) use full_text_populations::open as open_full_text;
mod grants;
mod hyperscale_log_components;
mod index_operations;
mod indexes;
mod objects;
mod page_holders;
pub use page_holders::PageHolderCapture;
pub(crate) use page_holders::open as open_page_holders;
mod page_population;
pub use page_population::PagePopulationCapture;
pub(crate) use page_population::open as open_page_population;
mod page_waits;
mod page_writers;
pub use page_writers::PageWriterCapture;
pub(crate) use page_writers::open as open_page_writers;
mod partitions;
mod readable_secondary_recovery;
pub use readable_secondary_recovery::RecoveryCapture;
pub(crate) use readable_secondary_recovery::open as open_recovery;
mod recipes;
pub use activity::ActivityCensusCapture;
pub use backup_history::BackupHistoryCapture;
pub(crate) use backup_history::open as open_backup_history;
pub use blocking::BlockingCapture;
pub(crate) use blocking::open as open_blocking;
pub use recipes::{
    MssqlCollectionPlan, MssqlFrozenKind, RegisteredCollection, collections_for, deadlock_selection, plan_collection,
};
mod replication;
pub use replication::ReplicationCapture;
pub(crate) use replication::open as open_replication;
mod request_memory;
pub use request_memory::GrantCapture;
pub(crate) use request_memory::open as open_request_memory;
mod retained_definitions;
mod streamed;
pub use retained_definitions::require_retained_cache_budget;
pub use streamed::cache::CacheCapture;
pub(crate) use streamed::cache::open as open_cache;
pub use streamed::catalog::CatalogCapture;
pub(crate) use streamed::catalog::open as open_catalog;
mod table_memory;
pub use table_memory::TableMemoryCapture;
pub(crate) use table_memory::open as open_table_memory;
mod task_space;
pub use task_space::TaskSpaceCapture;
pub(crate) use task_space::open as open_task_space;
mod triggers;
mod worker_starvation;
use crate::query_store::decode;
pub use worker_starvation::WorkerCapture;
pub(crate) use worker_starvation::open as open_worker;
pub(crate) mod activity;
mod cursor;
mod database_acquisition;
mod definitions;
mod description;
pub(crate) use description::query_history_identity;
mod discovery;
pub(crate) use discovery::discover;
mod events;
pub(crate) use events::open as open_deadlocks;
pub use events::{DeadlockCapture, DeadlockSelection};
mod foreign_keys;
mod point;
mod progress;
mod resource_rows;
mod resources;
pub use resources::{
    ManagedInstanceCapture, ManagedInstanceSelection, ResourceHistoryCapture, ResourceHistorySelection,
};
pub(crate) use resources::{discover_resources, open as open_resource_history, open_managed_instance};
mod state;
mod statistics;
mod subject;
mod tables;

#[cfg(any(test, feature = "native-test-support"))]
pub(crate) fn source(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
) -> Result<Box<dyn TelemetrySource>> {
    recipes::open(pool, request, host, port)
}

pub(crate) fn profile_source(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
    profile: &culprit_core::telemetry::SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    use culprit_core::telemetry::{RecipeSelector, SnapshotDataset, TelemetryCollection};
    match profile.selector() {
        RecipeSelector::Collection(TelemetryCollection::Activity) => {
            Ok(Box::new(activity::for_profile(pool, request, host, port, profile)?))
        }
        RecipeSelector::Collection(TelemetryCollection::DeadlockHistory) => {
            let selection = recipes::deadlock_selection(request, true)?;
            let approval =
                culprit_core::facts::mssql::activity_read_approval(request, profile, crate::verify_builtin_safety)?;
            let native = events::open(
                pool,
                selection,
                host,
                port,
                Some(approval),
                culprit_core::facts::mssql::deadlock_record_size,
            )?;
            Ok(Box::new(culprit_core::facts::mssql::RetainedHistorySource::deadlocks(
                native,
                request,
                culprit_core::facts::mssql::bind_reader_work,
            )))
        }
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Settings)) => {
            let approval =
                culprit_core::facts::mssql::activity_read_approval(request, profile, crate::verify_builtin_safety)?;
            let native = settings::open(pool, &request.budget, host, port, Some(approval))?;
            Ok(Box::new(culprit_core::facts::mssql::bind_settings_capture(
                native,
                request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        RecipeSelector::Collection(TelemetryCollection::Snapshot(
            SnapshotDataset::Operational
            | SnapshotDataset::Mssql(MssqlDataset::MemoryFailures)
            | SnapshotDataset::Mssql(MssqlDataset::WaitCounters),
        )) => state::profile_source(pool, request, host, port, profile),
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Cleanup)) => {
            culprit_core::facts::mssql::require_cleanup_selection(request)?;
            let approval =
                culprit_core::facts::mssql::activity_read_approval(request, profile, crate::verify_builtin_safety)?;
            let native = cleanup::open(pool, &request.budget, host, port, Some(approval))?;
            Ok(Box::new(culprit_core::facts::mssql::bind_cleanup_capture(
                native,
                request,
                culprit_core::facts::mssql::bind_reader_work,
            )?))
        }
        _ => Err(culprit_model::Error::new(
            culprit_model::ErrorCode::Unsupported,
            culprit_model::t!("collection.unsupported"),
        )),
    }
}

pub(crate) fn safety_source(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
    profile: &culprit_core::telemetry::SourceProfileAdmission,
) -> Result<Box<dyn TelemetrySource>> {
    use culprit_core::read_adapter::{GuardedTelemetrySource, SourceProfileGuard};
    use culprit_core::telemetry::{FocusedRecipeKind, RecipeSelector, SnapshotDataset, TelemetryCollection};
    match profile.selector() {
        RecipeSelector::Collection(TelemetryCollection::Activity)
        | RecipeSelector::Collection(TelemetryCollection::DeadlockHistory)
        | RecipeSelector::Collection(TelemetryCollection::Snapshot(
            SnapshotDataset::Settings
            | SnapshotDataset::Operational
            | SnapshotDataset::Cleanup
            | SnapshotDataset::Mssql(MssqlDataset::MemoryFailures)
            | SnapshotDataset::Mssql(MssqlDataset::WaitCounters),
        )) => profile_source(pool, request, host, port, profile),
        RecipeSelector::Focused(FocusedRecipeKind::Blocking) => {
            blocking::profile_source(pool, request, host, port, profile)
        }
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::HyperscaleLogComponents,
        ))) => {
            if hyperscale_log_components::bounded_budget(&request.budget) != request.budget {
                return Err(crate::read::invalid_data());
            }
            let guard = SourceProfileGuard::new(request, profile)?;
            let io = Session::collection(pool, request.budget.clone())?.with_profile(guard.native_guard());
            let inner = streamed::StreamedSnapshot::with_io(
                io,
                request,
                host,
                port,
                hyperscale_log_components::HyperscaleLogComponents,
            )?;
            Ok(Box::new(GuardedTelemetrySource::new(inner, guard)))
        }
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::TaskSpace))) => {
            let scope = culprit_core::facts::mssql::task_space_request(request)?;
            let guard = SourceProfileGuard::new(request, profile)?;
            let native = task_space::open(pool, scope, &request.budget, host, port, Some(guard.native_guard()))?;
            let inner = culprit_core::facts::mssql::bind_task_space_capture(
                native,
                request,
                culprit_core::facts::mssql::bind_reader_work,
            )?;
            Ok(Box::new(GuardedTelemetrySource::new(inner, guard)))
        }
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::QueryCompilation,
        ))) => {
            if compilation::bounded_budget(&request.budget) != request.budget {
                return Err(crate::read::invalid_data());
            }
            let guard = SourceProfileGuard::new(request, profile)?;
            let io = Session::collection(pool, request.budget.clone())?.with_profile(guard.native_guard());
            let inner = streamed::StreamedSnapshot::with_io(io, request, host, port, compilation::QueryCompilation)?;
            Ok(Box::new(GuardedTelemetrySource::new(inner, guard)))
        }
        _ => Err(crate::read::invalid_data()),
    }
}

#[cfg(test)]
pub(crate) fn page_wait_source_from_reader<R: crate::read::NativeRead + 'static>(
    reader: crate::activity::ActivityReader<R>,
    request: &CollectionRequest,
) -> Result<Box<dyn TelemetrySource>> {
    Ok(Box::new(page_waits::PageWaitSource::from_reader(reader, request)?))
}

pub(crate) fn qualification_source(
    pool: Arc<Pool>,
    request: &CollectionRequest,
    host: String,
    port: u16,
) -> Result<Box<dyn TelemetrySource>> {
    if request.collection()
        != culprit_core::telemetry::TelemetryCollection::Snapshot(culprit_core::telemetry::SnapshotDataset::Mssql(
            MssqlDataset::QueryCompilation,
        ))
    {
        return Err(CollectionStop::InvalidPage.error());
    }
    Ok(Box::new(streamed::StreamedSnapshot::for_native_measurement(
        pool,
        request,
        host,
        port,
        compilation::QueryCompilation,
    )?))
}

pub(crate) fn recipes() -> Vec<culprit_core::telemetry::RecipeDescriptor> {
    recipes::declarations()
}

mod query_history;
use crate::{conn::Pool, read::ReadSession as Session};
use culprit_core::telemetry::{CollectionRequest, TelemetrySource};
use culprit_model::Result;
use culprit_protocol::CollectionStop;
pub use query_history::HistorySelection;
pub(crate) use query_history::open as open_query_history;
use std::sync::Arc;

#[cfg(test)]
pub(crate) mod history_tests;

#[cfg(test)]
mod native_history;
