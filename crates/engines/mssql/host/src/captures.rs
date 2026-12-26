//! Bind what SQL Server's readers return to the records of a capture, and a question to the reader that answers it.
use culprit_core::{
    facts::{
        EngineFact, MssqlFact,
        mssql::{bind_plan, focused_request_memory, resource_pool_settings_selection},
    },
    telemetry::*,
};
use culprit_mssql::read_sources::STATE_RECORD_ENVELOPE_BYTES;

mod agent;
mod backup_history;
mod blocking;
mod cache;
mod cache_entry;
mod capture_binding;
mod catalog;
mod census;
mod change_capture;
mod cleanup;
mod columnstore;
mod compiler;
mod counter;
mod current_work;
mod execution;
mod extended_events;
mod full_text;
mod grant;
mod live;
mod local_point;
mod logical;
mod managed_instance;
mod missing_index;
mod operational;
mod page;
mod pool_settings;
mod processor;
mod qualification;
mod query_plan;
mod query_store_definitions;
mod query_store_history;
mod query_store_source;
mod recovery;
mod replication;
mod resource_history;
mod resource_observations;
mod retained_history_source;
mod selected_snapshot;
mod settings;
mod storage;
mod table_memory;
mod task;
mod tuning;
mod worker;

pub(crate) use agent::bind_agent_inventory;
pub(crate) use cache::CacheBinding;
#[cfg(all(test, debug_assertions))]
pub(crate) use cache::cache_dataset;
pub(crate) use capture_binding::CaptureBinding;
#[cfg(all(test, debug_assertions))]
pub(crate) use catalog::catalog_dataset;
pub(crate) use catalog::{CatalogBinding, prepare_catalog_capture};
pub(crate) use census::activity_read_approval;
#[cfg(test)]
pub(crate) use census::bind_census;
pub(crate) use cleanup::{bind_cleanup_horizon, bind_persistent_versions};
pub(crate) use compiler::bind_compiler_gateway;
pub(crate) use grant::bind_execution_grant;
pub(crate) use live::bind_live;
pub(crate) use logical::LogicalBinding;
pub(crate) use managed_instance::prepare_managed_instance_capture;
pub(crate) use page::bind_page_wait_snapshot;
pub(crate) use qualification::assess_recipe_qualification;
pub(crate) use query_store_source::QueryStoreHistoryBinding;
#[cfg(test)]
pub(crate) use replication::bind_replication_frame;
pub(crate) use resource_history::{bind_resource_discovery, bind_resource_measurement};
pub(crate) use retained_history_source::{DeadlockHistoryBinding, ResourceHistoryBinding, deadlock_record_size};
pub(crate) use task::bind_task_space_snapshot;

/// Bind an independently settled request point. Reader connection identity carries no cross-poll cache authority.
pub(crate) fn bind_progress(
    read: culprit_mssql::request_work::progress::MssqlProgress,
) -> culprit_model::error::Result<culprit_core::QueryProgress> {
    read.into_query_progress(bind_plan)
}

pub(crate) fn bind_query_compilation(
    point: culprit_mssql::query_store::compilation::MssqlQueryCompilation,
) -> culprit_model::error::Result<culprit_core::Observation> {
    Ok(bind_compilation_point(culprit_mssql::query_store::compilation::capture::CompilationPoint::new(point)?))
}

pub(crate) fn bind_compilation_point(
    point: culprit_mssql::query_store::compilation::capture::CompilationPoint,
) -> culprit_core::Observation {
    let (key, point) = point.into_parts();
    culprit_core::Observation::engine_sample(
        culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id,
        key,
        MssqlFact::MssqlQueryCompilation(Box::new(point)).into(),
    )
}

pub(crate) fn bind_activity_point(point: culprit_mssql::activity::MssqlActivityPoint) -> ActivityObservation {
    point.map_native(
        |context| context.map(|context| Box::new(context.map_native(SessionNativeContext::Mssql))),
        |lock| match lock {
            culprit_mssql::activity::locks::MssqlActivityLock::BlockingSession(point) => {
                culprit_core::blocking::NativeLockEvidence::MssqlBlockingSession(point)
            }
            culprit_mssql::activity::locks::MssqlActivityLock::Object(point) => {
                culprit_core::blocking::NativeLockEvidence::MssqlObject(point)
            }
        },
    )
}
