//! Authenticated resource observations need neither a live provider nor invented query ownership.

use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};
use culprit_model::{coverage::SourceOutcome, locate_error};
mod incident_history;
mod mssql;
mod mysql;
pub use incident_history::{incident_history, incident_history_in};
mod source_overhead;
pub use source_overhead::{source_overhead, source_overhead_in};
mod state;
use super::activity;
use state::CapturedState;
mod blocking;
pub use crate::local_capture_analysis::mssql::{
    backup_history, backup_history_in, cdc, cdc_in, change_feed, change_feed_in, columnstore_rowgroups,
    columnstore_rowgroups_in, configured_log_rates, configured_log_rates_in, database_properties_in,
    full_text_populations, full_text_populations_in, index_configuration, index_configuration_in, indexed_views,
    indexed_views_in, performance_counters_in, table_full_text, table_full_text_in, table_memory, table_memory_in,
    table_temporal, table_temporal_in, tempdb_metadata_memory, tempdb_metadata_memory_in,
};
pub use crate::local_capture_analysis::mysql::{galera, galera_in, group_replication, group_replication_in};
pub use blocking::blocking_in;
mod cached_plans;
pub use cached_plans::{cached_plans_in, explain_cached_plan_original_in};
pub use mssql::cache_entry_memory::{cache_entry_memory, cache_entry_memory_in};
pub mod cleanup;
pub use cleanup::{cleanup, cleanup_in};
pub use mssql::compilation::compilation_in;
pub use mssql::completed_spills::{completed_spills, completed_spills_in};
pub use mssql::instance_resources::{
    instance_resources, instance_resources_in, process_cpu_interval, process_cpu_interval_in,
};
pub use mssql::suspect_pages::{suspect_pages, suspect_pages_in};
pub use mssql::tuning::{tuning, tuning_in};
mod memory_clerks;
pub use memory_clerks::{memory_clerks, memory_clerks_in};
mod counter_ratios;
pub use counter_ratios::{counter_ratios, counter_ratios_in};
pub use mssql::compiler_admission::{compiler_admission, compiler_admission_in};
pub use mssql::wait_counters::{wait_counters, wait_counters_in};
mod focused_requests;
pub use focused_requests::{
    current_request_work, current_request_work_in, maintenance_progress, maintenance_progress_in,
};
mod maintenance_blocking;
pub use maintenance_blocking::maintenance_blocking_in;
pub mod jobs;
pub use jobs::jobs_in;
mod replication;
pub use replication::explain_read as explain_replication_read;
pub use replication::{replication, replication_in};
mod counters;
pub use counters::{connection_outcomes, connection_outcomes_in, statement_work_in};
pub use mssql::hyperscale_log_components::{hyperscale_log_components, hyperscale_log_components_in};
mod maintenance;
pub use maintenance::maintenance;
pub use mssql::page_waits::page_waits_in;
pub use mssql::request_memory::request_memory_in;
pub use mysql::session_memory::{session_memory, session_memory_in};
pub mod page_server_reads;
pub use page_server_reads::{page_server_reads, page_server_reads_in};
pub mod query_wait_fragments;
pub use query_wait_fragments::{query_wait_fragments, query_wait_fragments_in};
mod query_runtime_fragments;
pub use mssql::page_followup::{page_task_holders, page_task_holders_in, page_wait_writers};
pub use mssql::statement_grants::{statement_grants, statement_grants_in};
pub use mssql::task_space::task_space_in;
pub use mysql::runtime_distributions::{runtime_distributions, runtime_distributions_in};
pub use query_runtime_fragments::{query_runtime_fragments, query_runtime_fragments_in};

/// Catalog details from the same verified original used for historical analysis.
pub fn catalog_section_in(capture: &EvidenceCapture, roster: &Roster) -> Result<culprit_model::GenericSection> {
    let source = capture.source();
    let owner = roster.require(&source.target.engine())?;
    let dataset = source.observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?.dataset;
    if !capture.families().iter().any(|family| family.stream() == dataset.stream()) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let original = capture.verified_original()?;
    super::collected_evidence::native_operations::catalog_section_in(
        source,
        original.records().iter().map(|record| record.row()),
        original.is_read_complete(),
        roster,
        owner,
    )?
    .ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())
}

mod failures;
pub use failures::{
    memory_failures, memory_failures_from_original, memory_failures_in, native_failures, native_failures_from_original,
    native_failures_in,
};

fn invalid() -> culprit_model::error::Error {
    DeliveryProblem::Integrity.error()
}

fn admit_selected(capture: &EvidenceCapture, roster: &culprit_model::Roster) -> Result<()> {
    admit_captures_in(std::iter::once(capture), roster)
}

use culprit_evidence::original_projection::admit_captures_in;

/// A typed archive API can request the original's own declared report. The registration
/// selects and checks both its native dataset and its report kind.
fn selected_report(capture: &EvidenceCapture) -> Result<crate::LocalSnapshotReport> {
    let snapshot = capture.source().observation.snapshot().ok_or_else(|| locate_error!(invalid()))?;
    let read = CapturedState::reconstruct_selected(capture, snapshot.dataset)?;
    super::collected_evidence::native_operations::project_selected_report(read.as_read(), None)
        .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?
        .ok_or_else(|| locate_error!(invalid()))
}

/// Project the selected operational original with the same registered meaning used by retained analysis.
pub fn explain_operational_in(
    capture: &EvidenceCapture,
    kind: crate::LocalCaptureAnalysisKind,
    roster: &Roster,
    meaning: &crate::retained_synthesis::collected_evidence::native_operations::NativeMeaning,
) -> Result<(crate::collected_analysis::CollectedEvidenceContext, crate::LocalSnapshotReport)> {
    let (context, original) = culprit_evidence::original_projection::context::verified_in(capture, roster)?;
    let owner = roster.require(&original.source().target.engine())?;
    let read = CapturedState::reconstruct(&original)?;
    let report = crate::retained_synthesis::operational_reports::explain_in(kind, &read, owner, roster, meaning)?;
    Ok((context, report))
}

mod session_census;
mod storage;
pub use session_census::{session_census, session_census_in};
pub use storage::{storage, storage_in};

pub use mssql::pool_settings::{pool_settings, pool_settings_in};

pub use mssql::managed_instance_resources::{managed_instance_resources, managed_instance_resources_in};
