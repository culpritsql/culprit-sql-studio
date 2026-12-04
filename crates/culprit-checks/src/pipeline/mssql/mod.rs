//! SQL Server and Azure SQL operational report preparation.

pub(super) use super::{Snapshot, recorded_operational};

fn owns_snapshot(snapshot: &Snapshot) -> bool {
    snapshot.server.engine == culprit_core::engine_ids::MSSQL
}

pub(super) fn admit_explanation<R>(
    snapshot: &mut Snapshot,
    source: String,
    message: culprit_core::i18n::Message,
    result: culprit_core::Result<R>,
) -> Option<R> {
    if result.is_err() && !owns_snapshot(snapshot) {
        return None;
    }
    super::admit_explanation(snapshot, source, message, result)
}

pub(crate) mod change_capture;
pub(crate) mod cleanup;
pub(crate) mod compilation;
pub(crate) mod compiler_admission;
pub(crate) mod completed_spills;
pub(crate) mod database_properties;
pub(crate) mod full_text_populations;
pub(crate) mod hyperscale_log_components;
pub(crate) mod index_configuration;
pub(crate) mod indexed_views;
pub(crate) mod instance_resources;
pub(crate) mod managed_instance_resources;
pub(crate) mod memory_clerks;
pub(crate) mod numa_nodes;
pub(crate) mod page_server_reads;
pub(crate) mod performance_counters;
pub(crate) mod pool_settings;
pub(crate) mod query_runtime_fragments;
pub(crate) mod query_wait_fragments;
pub(crate) mod storage;
pub(crate) mod suspect_pages;
pub(crate) mod table_full_text;
pub(crate) mod table_memory;
pub(crate) mod table_temporal;
pub(crate) mod tempdb_metadata_memory;

pub(super) fn explained_memory_failures(snapshot: &mut Snapshot) -> Option<culprit_core::RetainedFailureReport> {
    let captured = culprit_core::facts::mssql::memory_failures(snapshot)?;
    let source = snapshot.sources.iter().find(|source| source.source == captured.source);
    let result = crate::memory_failures::explain(captured, source);
    let source_id = captured.source.clone();
    admit_explanation(snapshot, source_id, culprit_core::message!("view.memory_failures.invalid_capture"), result)
}

pub(super) fn explained_page_waits(
    snapshot: &mut Snapshot,
    access: culprit_core::EngineAccess,
) -> Option<culprit_core::PageWaitReport> {
    let captured = culprit_core::facts::mssql::page_waits(snapshot)?;
    let source = snapshot.sources.iter().find(|source| source.source == captured.source);
    let result = if captured.is_valid()
        && captured.observations.iter().all(|row| row.fits_database_capture(&snapshot.server.database))
    {
        let rows: Vec<_> = captured.observations.iter().collect();
        crate::page_waits::explain(&rows, source, None, access)
    } else {
        Err(culprit_core::Error::invalid(culprit_core::t!("view.page_waits.invalid_capture")))
    };
    let source_id = captured.source.clone();
    admit_explanation(snapshot, source_id, culprit_core::message!("view.page_waits.invalid_capture"), result)
}

pub(super) fn explained_task_space(
    snapshot: &mut Snapshot,
    access: culprit_core::EngineAccess,
) -> Option<culprit_core::TaskSpaceReport> {
    let captured = culprit_core::facts::mssql::task_space(snapshot)?;
    let source = snapshot.sources.iter().find(|source| source.source == captured.source);
    let result = if captured.is_valid()
        && captured.observations.iter().all(|row| row.fits_database_capture(&snapshot.server.database))
    {
        let rows: Vec<_> = captured.observations.iter().collect();
        crate::task_space::explain(&rows, source, access)
    } else {
        Err(culprit_core::Error::invalid(culprit_core::t!("view.task_space.invalid_capture")))
    };
    let source_id = captured.source.clone();
    admit_explanation(snapshot, source_id, culprit_core::message!("view.task_space.invalid_capture"), result)
}
