//! SQL Server and Azure SQL operational report preparation.

pub(super) use super::{Snapshot, recorded_operational};

fn owns_snapshot(snapshot: &Snapshot) -> bool {
    snapshot.server.engine == culprit_portable_roster::engine_ids::MSSQL
}

pub(super) fn admit_explanation<R>(
    snapshot: &mut Snapshot,
    source: String,
    message: culprit_model::i18n::Message,
    result: culprit_model::error::Result<R>,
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
pub(super) mod configured_log_rates;
pub(super) mod counter_ratios;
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
pub(crate) mod table_full_text;
pub(crate) mod table_memory;
pub(crate) mod table_temporal;
pub(crate) mod tempdb_metadata_memory;

pub(super) fn explained_memory_failures(snapshot: &mut Snapshot) -> Option<crate::RetainedFailureReport> {
    let captured = crate::facts::mssql::memory_failures(snapshot)?;
    let source = snapshot.sources.iter().find(|source| *source.source == *captured.source);
    let result = culprit_mssql::memory_failures::explain(
        captured,
        source,
        crate::telemetry::diagnostic_original_input_qualification(None),
    );
    let source_id = captured.source.clone();
    admit_explanation(snapshot, source_id, culprit_model::message!("view.memory_failures.invalid_capture"), result)
}

pub(super) fn explained_page_waits(
    snapshot: &mut Snapshot,
    access: culprit_model::engine_access::EngineAccess,
) -> Option<culprit_mssql::request_work::page_waits::report::PageWaitReport> {
    let captured = crate::facts::mssql::page_waits(snapshot)?;
    let source = snapshot.sources.iter().find(|source| *source.source == *captured.source);
    let result = if captured.is_valid_for_database(&snapshot.server.database) {
        let rows: Vec<_> = captured.observations.iter().collect();
        crate::analysis::page_waits::explain(&rows, source, None, access)
    } else {
        Err(culprit_model::error::Error::invalid(culprit_model::t!("view.page_waits.invalid_capture")))
    };
    let source_id = captured.source.clone();
    admit_explanation(snapshot, source_id, culprit_model::message!("view.page_waits.invalid_capture"), result)
}

pub(super) fn explained_task_space(
    snapshot: &mut Snapshot,
    access: culprit_model::engine_access::EngineAccess,
) -> Option<culprit_mssql_portable::reports::task_space::TaskSpaceReport> {
    let captured = crate::facts::mssql::task_space(snapshot)?;
    let source = snapshot.sources.iter().find(|source| *source.source == *captured.source);
    let result = if captured.is_valid_for_database(&snapshot.server.database) {
        let rows: Vec<_> = captured.observations.iter().collect();
        culprit_mssql::request_work::task_space::report::explain(&rows, source, access.grammar())
    } else {
        Err(culprit_model::error::Error::invalid(culprit_model::t!("view.task_space.invalid_capture")))
    };
    let source_id = captured.source.clone();
    admit_explanation(snapshot, source_id, culprit_model::message!("view.task_space.invalid_capture"), result)
}

pub(super) mod operational_sections;
