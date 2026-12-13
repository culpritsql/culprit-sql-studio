//! Authenticated resource observations need neither a live provider nor invented query ownership.

use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::remap_integrity;
use crate::telemetry::*;
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};
use culprit_model::{coverage::SourceOutcome, locate_error};
mod incident_history;
mod mssql;
mod mysql;
pub use incident_history::{incident_history, incident_history_in};
mod source_overhead;
pub use source_overhead::{source_overhead, source_overhead_in};
mod state;
use state::CapturedState;
mod activity;
mod blocking;
pub mod references;
pub use blocking::blocking_in;
pub use mssql::backup_history::backup_history;
pub use mssql::cache_entry_memory::cache_entry_memory;
pub use mssql::cached_plans::{cached_plans_in, explain_cached_plan_original_in};
pub use mssql::change_feed::change_feed;
pub use mssql::columnstore_rowgroups::columnstore_rowgroups;
pub use mssql::full_text_populations::full_text_populations;
pub use mssql::table_memory::table_memory;
pub mod cleanup;
pub use cleanup::cleanup;
pub use mssql::cdc::cdc;
pub use mssql::compilation::compilation_in;
pub use mssql::completed_spills::completed_spills;
pub use mssql::instance_resources::{instance_resources, process_cpu_interval};
pub use mssql::suspect_pages::suspect_pages;
pub(super) use mssql::table_full_text::from_read as table_full_text_from_read;
pub use mssql::table_full_text::table_full_text;
pub(super) use mssql::table_temporal::from_read as table_temporal_from_read;
pub use mssql::table_temporal::table_temporal;
pub use mssql::tuning::tuning;
mod memory_clerks;
pub use memory_clerks::memory_clerks;
pub use mssql::database_properties::database_properties_in;
pub use mssql::tempdb_metadata_memory::tempdb_metadata_memory;
mod counter_ratios;
pub use counter_ratios::counter_ratios;
pub use mssql::compiler_admission::compiler_admission;
pub use mssql::performance_counters::performance_counters_in;
pub use mssql::wait_counters::{wait_counters, wait_counters_in};
mod maintenance_progress;
pub use maintenance_progress::maintenance_progress;
mod maintenance_blocking;
pub use maintenance_blocking::maintenance_blocking_in;
mod current_request_work;
pub use current_request_work::current_request_work;
pub mod jobs;
pub use jobs::jobs_in;
mod replication;
pub use replication::explain_read as explain_replication_read;
pub use replication::{replication, replication_in};
mod connection_outcomes;
pub use connection_outcomes::connection_outcomes;
pub use mssql::configured_log_rates::configured_log_rates;
pub use mssql::hyperscale_log_components::hyperscale_log_components;
mod maintenance;
pub use maintenance::maintenance;
pub use mssql::page_waits::page_waits_in;
pub use mssql::request_memory::request_memory_in;
pub use mysql::session_memory::{session_memory, session_memory_in};
pub mod page_server_reads;
pub use page_server_reads::page_server_reads;
pub mod query_wait_fragments;
pub use query_wait_fragments::query_wait_fragments;
mod query_history_fragments;
mod query_runtime_fragments;
pub use mssql::page_task_holders::page_task_holders;
pub use mssql::page_wait_writers::page_wait_writers;
pub use query_runtime_fragments::query_runtime_fragments;
mod statement_work;
pub use mssql::statement_grants::statement_grants;
pub use mssql::task_space::task_space_in;
pub use mysql::runtime_distributions::runtime_distributions;
pub use statement_work::statement_work_in;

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
    let read = references::operational_read(capture, snapshot.dataset)?;
    super::collected_evidence::native_operations::project_selected_report(&read, None)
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
    let read = crate::retained_synthesis::original_projection::operational_read(&original)?;
    let report = crate::retained_synthesis::operational_reports::explain_in(kind, &read, owner, roster, meaning)?;
    Ok((context, report))
}

mod query_store_definitions;

mod session_census;
mod storage;
pub use session_census::session_census;
pub use storage::storage;

pub use mysql::group_replication::group_replication;

pub use mysql::galera::galera;

pub use mssql::pool_settings::pool_settings;

pub use mssql::managed_instance_resources::managed_instance_resources;

pub use mssql::index_configuration::index_configuration;

pub use mssql::indexed_views::indexed_views;
