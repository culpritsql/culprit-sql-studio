//! Native collection adapters over bounded statistics readers and stable parameterized queries.
use culprit_mssql_knowledge::dataset::MssqlDataset;
use culprit_mssql_knowledge::focused_recipe::MssqlFocusedRecipeKind;
mod backup_history;
mod blocking;
mod cache_entry_memory;
mod cached_definitions;
mod cached_runtime;
mod change_capture;
mod check_constraints;
mod cleanup;
mod native_clock;
pub use cleanup::CleanupCapture;
pub(crate) use cleanup::open as open_cleanup;
mod columns;
mod columnstore_rowgroups;
mod compilation;
mod compiler_admission;
pub use compiler_admission::CompilerCapture;
pub(crate) use compiler_admission::open as open_compiler;
mod current_execution_profile;
mod current_request_work;
mod full_text_populations;
mod grants;
mod hyperscale_log_components;
mod index_operations;
mod indexes;
mod objects;
mod page_population;
pub use page_population::PagePopulationCapture;
pub(crate) use page_population::open as open_page_population;
mod page_waits;
mod partitions;
mod readable_secondary_recovery;
mod recipes;
pub use activity::ActivityCensusCapture;
pub use backup_history::BackupHistoryCapture;
pub(crate) use backup_history::open as open_backup_history;
pub use blocking::BlockingCapture;
pub(crate) use blocking::open as open_blocking;
pub use recipes::{MssqlCollectionPlan, MssqlFrozenKind, RegisteredCollection, plan_collection};
mod replication;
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
mod foreign_keys;
mod point;
mod progress;
mod resource_rows;
mod resources;
pub(crate) use resources::discover_resources;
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
            events::profile_source(pool, request, host, port, profile)
        }
        RecipeSelector::Collection(TelemetryCollection::Snapshot(
            SnapshotDataset::Settings
            | SnapshotDataset::Operational
            | SnapshotDataset::Mssql(MssqlDataset::MemoryFailures)
            | SnapshotDataset::Mssql(MssqlDataset::WaitCounters),
        )) => state::profile_source(pool, request, host, port, profile),
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Cleanup)) => {
            culprit_core::facts::mssql::require_cleanup_selection(request)?;
            let approval =
                culprit_core::facts::mssql::activity_read_approval(request, profile, crate::verify_builtin_safety)?;
            let native = cleanup::open(pool, &request.budget, host, port, Some(approval))?;
            Ok(Box::new(culprit_core::facts::mssql::bind_cleanup_capture(native, request, |work| {
                culprit_core::telemetry::ReadWorkMetrics::from_mssql_session(work.client, work.session)
            })?))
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
    use crate::activity::{ActivityReader, IdentityDetail, ReadOptions};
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
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::ReadableSecondaryRecovery)) => {
            readable_secondary_recovery::profile_source(pool, request, host, port, profile)
        }
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::RequestMemory))
        | RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::CurrentRequestMemory,
        ))) => {
            let guard = SourceProfileGuard::new(request, profile)?;
            let lookup = culprit_core::facts::mssql::grant_request(request)?;
            let reader = request_memory::open(pool, lookup, &request.budget, host, port, Some(guard.native_guard()))?;
            let inner = culprit_core::facts::mssql::bind_grant_capture(reader, request, |work| {
                culprit_core::telemetry::ReadWorkMetrics::from_mssql_session(work.client, work.session)
            })?;
            Ok(Box::new(GuardedTelemetrySource::new(inner, guard)))
        }
        RecipeSelector::Focused(
            FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWait)
            | FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageTaskHolders)
            | FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitWriters)
            | FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::PageWaitTasks),
        ) => {
            let bounded = page_waits::bounded_request(request)?;
            if bounded.budget != request.budget {
                return Err(crate::read::invalid_data());
            }
            let guard = SourceProfileGuard::new(request, profile)?;
            let options = ReadOptions { budget: request.budget.clone(), identity: IdentityDetail::Endpoint };
            let reader = ActivityReader::open_profiled_collection(pool, options, host, port, guard.native_guard())?;
            let inner = page_waits::PageWaitSource::from_reader(reader, request)?;
            Ok(Box::new(GuardedTelemetrySource::new(inner, guard)))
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
        RecipeSelector::Focused(FocusedRecipeKind::CurrentRequestWork) => {
            if current_request_work::bounded_budget(&request.budget) != request.budget {
                return Err(crate::read::invalid_data());
            }
            let guard = SourceProfileGuard::new(request, profile)?;
            let io = Session::collection(pool, request.budget.clone())?.with_profile(guard.native_guard());
            let inner = current_request_work::Source::with_io(io, request, host, port)?;
            Ok(Box::new(GuardedTelemetrySource::new(inner, guard)))
        }
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(
            MssqlDataset::CurrentExecutionProfile,
        ))) => {
            if current_execution_profile::bounded_budget(&request.budget) != request.budget {
                return Err(crate::read::invalid_data());
            }
            let guard = SourceProfileGuard::new(request, profile)?;
            let io = Session::collection(pool, request.budget.clone())?.with_profile(guard.native_guard());
            let inner = current_execution_profile::CurrentExecutionProfileSource::with_io(io, request, host, port)?;
            Ok(Box::new(GuardedTelemetrySource::new(inner, guard)))
        }
        RecipeSelector::Focused(FocusedRecipeKind::Mssql(MssqlFocusedRecipeKind::CacheEntryMemory)) => {
            if cache_entry_memory::bounded_budget(&request.budget) != request.budget {
                return Err(crate::read::invalid_data());
            }
            let guard = SourceProfileGuard::new(request, profile)?;
            let io = Session::collection(pool, request.budget.clone())?.with_profile(guard.native_guard());
            let inner = cache_entry_memory::CacheEntryMemorySource::with_io(io, request, host, port)?;
            Ok(Box::new(GuardedTelemetrySource::new(inner, guard)))
        }
        RecipeSelector::Collection(TelemetryCollection::Snapshot(SnapshotDataset::Mssql(MssqlDataset::TaskSpace))) => {
            let scope = culprit_core::facts::mssql::task_space_request(request)?;
            let guard = SourceProfileGuard::new(request, profile)?;
            let native = task_space::open(pool, scope, &request.budget, host, port, Some(guard.native_guard()))?;
            let inner = culprit_core::facts::mssql::bind_task_space_capture(native, request, |work| {
                ReadWorkMetrics::from_mssql_session(work.client, work.session)
            })?;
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

pub(crate) fn profile_selectors() -> Vec<culprit_core::telemetry::RecipeSelector> {
    recipes::profile_selectors()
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
use culprit_core::telemetry::{CollectionRequest, ReadWorkMetrics, TelemetrySource};
use culprit_model::Result;
use culprit_protocol::CollectionStop;
pub use query_history::HistorySelection;
pub(crate) use query_history::open as open_query_history;
use std::sync::Arc;

#[cfg(test)]
pub(crate) mod history_tests;

#[cfg(test)]
mod native_history;
