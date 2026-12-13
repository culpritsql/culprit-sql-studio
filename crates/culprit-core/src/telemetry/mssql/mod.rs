//! SQL Server telemetry observations, catalog definitions, and operational snapshots.
use super::{CollectionDescription, CollectionSelection, Result, SnapshotDataset};
use culprit_mssql::request_work::page_waits::capture::ActivityRequestSelector;
use culprit_protocol::{DiagnosticCaptureRef, NativeReadContext};

#[cfg(test)]
mod azure_replica_state;
mod backup_history;
mod cached_definitions;
mod cached_runtime_read;
mod cdc;
mod change_capture;
mod change_feed;
mod cleanup;
mod columnstore_rowgroups;
mod compilation;
pub(in crate::telemetry) mod compiler_admission;
mod configured_log_rates;
mod counter_read;
mod current_execution_profile;
mod database_properties;
mod full_text_populations;
mod hyperscale_log_components;
mod hyperscale_replicas;
#[cfg(test)]
mod indexes;
mod instance_resources;
mod memory_clerks;
mod memory_failures;
mod page_waits;
mod pool_current;
mod relational_input_proof;
pub(in crate::telemetry) mod request_resources;
mod storage;
mod suspect_pages;
mod table_memory;
pub(in crate::telemetry) mod worker_starvation;

pub use backup_history::{backup_history_context, backup_history_header_is_valid};
pub(crate) use backup_history::{backup_history_point_fits_source, qualified_backup_original};
pub use cached_definitions::{
    bind_retained_parameter_context, parameter_context_matches_source, source_supports_parameter_context,
};
pub use cached_runtime_read::{
    CachedRuntimeRead, CachedRuntimeReadOrigin, cached_statement_read_id, cached_statement_read_key,
};
pub use cdc::cdc_header_is_valid;
pub use cdc::cdc_point_fits_source;
pub use change_capture::{
    RecordedChangeCaptureHistories, cdc_from_capture, cdc_from_original, change_feed_from_capture,
    change_feed_from_original, valid_change_capture_header,
};
pub use change_feed::change_feed_point_fits_source;
pub use cleanup::{CleanupSnapshot, MAX_CLEANUP_OBSERVATIONS};
pub(crate) use columnstore_rowgroups::qualified_columnstore_original;
pub use columnstore_rowgroups::{
    columnstore_point_fits_source, columnstore_rowgroup_context, columnstore_rowgroup_header_is_valid,
};
pub use compilation::{
    CompilationSnapshot, compilation_baseline_from_observations, compilation_baseline_from_snapshot,
    compilation_counter_point,
};
pub use compiler_admission::CompilerAdmissionReferences;
pub use compiler_admission::{CompilerAdmissionSnapshot, CompilerWaiterObservation, compiler_gateway_facts};
pub use configured_log_rates::configured_log_rate_read;
pub use current_execution_profile::{
    CurrentExecutionProfileReport, MssqlCurrentExecutionProfilePoint, execution_profile_fits_source,
};
pub(crate) use database_properties::database_properties_point_fits_source;
pub use database_properties::database_properties_read;
pub use full_text_populations::full_text_point_fits_source;
pub use full_text_populations::{
    full_text_population_context, full_text_population_header_is_valid, full_text_populations_from_capture,
    full_text_populations_from_original,
};
pub use hyperscale_log_components::HyperscaleLogComponentRead;
pub(crate) use hyperscale_log_components::{component_fits_source, component_read};
pub(crate) use instance_resources::instance_resource_point_fits_source;
pub use instance_resources::instance_resource_read;
pub use page_waits::{
    MssqlPageTaskHolder, MssqlPageTaskHolderPoint, PageTaskHolderFocus, PageTaskHolderObservation, PageWaitObservation,
    PageWaitSnapshot, PageWaitWriterCandidate, PageWaitWriterFocus, PageWaitWriterObservation, PageWaitWriterRequest,
    page_wait_fits_source,
};
pub use pool_current::{MssqlPoolOperationalRead, mssql_pool_current_authority};
pub(crate) use pool_current::{pool_accepts_operational, pool_authority_matches_snapshot};
pub use relational_input_proof::{
    bind_cached_relational_inputs, bind_retained_relational_inputs, cached_plan_proofs_match,
    cached_relational_inputs_match, retained_plan_proofs_match, retained_relational_inputs_match,
    source_supports_relational_inputs,
};
pub(crate) use request_resources::request_grant_fits_source;
pub use request_resources::{ExecutionGrantObservation, RequestMemorySnapshot, request_memory_acquisition_context};
pub(crate) use storage::database_file_fits_source;
pub use suspect_pages::{
    retained_suspect_pages, suspect_page_context, suspect_page_observation, suspect_page_sample,
    suspect_pages_header_is_valid,
};
pub(crate) use suspect_pages::{
    retained_suspect_pages_from_captured, selected_description as selected_suspect_pages_description,
};
pub use table_memory::table_memory_point_fits_source;
pub use table_memory::{
    table_memory_context, table_memory_from_capture, table_memory_from_original, table_memory_header_is_valid,
};
pub use worker_starvation::{
    MAX_PRESENTED_WORKER_ACTORS, MssqlWorkerRequest, MssqlWorkerStarvationPoint, WorkerBlockingContribution,
    WorkerStarvationEvidence, worker_point_fits_source, worker_starvation_evidence,
};

pub(in crate::telemetry) fn page_wait_tasks_selection(
    activity: DiagnosticCaptureRef,
    original_context: Box<NativeReadContext>,
    original_requests: Vec<ActivityRequestSelector>,
) -> CollectionSelection {
    crate::facts::mssql::page_wait_tasks_selection(activity, original_context, original_requests)
}

impl PageWaitWriterFocus {
    pub fn selection(&self) -> CollectionSelection {
        crate::facts::mssql::page_wait_writers_selection(Box::new(self.clone()))
    }
}

impl PageTaskHolderFocus {
    pub fn selection(&self) -> CollectionSelection {
        crate::facts::mssql::page_task_holders_selection(Box::new(self.clone()))
    }
}

mod grants;
pub use grants::StatementGrantSnapshot;

mod wait_counter_snapshot;
pub use wait_counter_snapshot::{MAX_WAIT_COUNTER_OBSERVATIONS, WaitCounterSnapshot};
