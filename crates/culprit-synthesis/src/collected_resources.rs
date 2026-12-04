//! Authenticated resource observations need neither a live provider nor invented query ownership.
use crate::remap_integrity;
use culprit_core::evidence::EvidenceCapture;
use culprit_core::evidence::NativeProjection;
use culprit_core::{
    SourceOutcome, SourceState, collected_resource_analysis::CollectedRetainedFailureAnalysis, locate_error,
    operations::MemoryFailureSnapshot, telemetry::*,
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::original_projection::OriginalProjection;
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};
mod incident_history;
mod mssql;
mod mysql;
pub use incident_history::{incident_history, incident_history_in};
mod source_overhead;
pub use source_overhead::{source_overhead, source_overhead_in};
pub mod state;
use state::CapturedState;
pub use state::read_outcome;
mod activity;
mod blocking;
pub mod references;
pub use backup_history::backup_history;
pub use blocking::blocking_in;
pub use cache_entry_memory::cache_entry_memory;
#[cfg(any(test, feature = "test-support"))]
pub use cached_plans::{cached_plans, explain_cached_plan_original};
pub use cached_plans::{cached_plans_in, explain_cached_plan_original_in};
pub use change_feed::change_feed;
pub use columnstore_rowgroups::columnstore_rowgroups;
pub use full_text_populations::full_text_populations;
use mssql::backup_history;
use mssql::cache_entry_memory;
use mssql::cached_plans;
use mssql::cdc;
use mssql::change_feed;
use mssql::columnstore_rowgroups;
use mssql::full_text_populations;
use mssql::table_memory;
pub use table_memory::table_memory;
pub mod cleanup;
pub use cdc::cdc;
pub use cleanup::cleanup;
pub use completed_spills::completed_spills;
pub use instance_resources::{instance_resources, process_cpu_interval};
pub use mssql::compilation::compilation_in;
use mssql::compiler_admission;
use mssql::completed_spills;
use mssql::database_properties;
use mssql::instance_resources;
use mssql::suspect_pages;
pub use mssql::table_full_text;
pub use mssql::table_temporal;
pub use mssql::tuning::tuning;
pub use suspect_pages::suspect_pages;
pub use table_full_text::table_full_text;
pub use table_temporal::table_temporal;
mod memory_clerks;
pub use database_properties::database_properties_in;
pub use memory_clerks::memory_clerks;
use mssql::tempdb_metadata_memory;
pub use tempdb_metadata_memory::tempdb_metadata_memory;
mod counter_ratios;
pub use compiler_admission::compiler_admission;
pub use counter_ratios::counter_ratios;
use mssql::performance_counters;
pub use mssql::wait_counters::{wait_counters, wait_counters_in};
pub use performance_counters::performance_counters_in;
mod maintenance_progress;
pub use maintenance_progress::maintenance_progress;
mod maintenance_blocking;
pub use maintenance_blocking::maintenance_blocking_in;
mod current_request_work;
pub use current_request_work::current_request_work;
pub mod jobs;
pub use jobs::jobs_in;
mod replication;
use mssql::configured_log_rates;
pub use replication::explain_read as explain_replication_read;
pub use replication::{replication, replication_in};
mod connection_outcomes;
pub use configured_log_rates::configured_log_rates;
pub use connection_outcomes::connection_outcomes;
pub use hyperscale_log_components::hyperscale_log_components;
use mssql::hyperscale_log_components;
mod maintenance;
pub use maintenance::maintenance;
use mssql::page_waits;
use mssql::request_memory;
use mysql::session_memory;
pub use page_waits::page_waits_in;
pub use request_memory::request_memory_in;
pub use session_memory::{session_memory, session_memory_in};
pub mod page_server_reads;
pub use page_server_reads::page_server_reads;
pub mod query_wait_fragments;
pub use query_wait_fragments::query_wait_fragments;
mod query_history_fragments;
mod query_runtime_fragments;
use mssql::page_task_holders;
use mssql::page_wait_writers;
pub use page_task_holders::page_task_holders;
pub use page_wait_writers::page_wait_writers;
pub use query_runtime_fragments::query_runtime_fragments;
mod statement_work;
use mssql::statement_grants;
use mssql::task_space;
pub use mysql::runtime_distributions::runtime_distributions;
pub use statement_grants::statement_grants;
pub use statement_work::statement_work_in;
pub use task_space::task_space_in;

pub use mssql::memory_failures::{memory_failures, memory_failures_from_original, memory_failures_in};
fn native_failures_target(
    source: &CollectionDescription,
) -> Result<(&StateSnapshotDescription, Option<SharedResourceIdentity>)> {
    let native = source.observation.snapshot().ok_or_else(|| DeliveryProblem::UnsupportedSchema.error())?;
    if native.dataset != SnapshotDataset::NativeFailures
        || native.dataset.stream() != TelemetryStream::OperationalSamples
    {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    let resource = match &source.target {
        CollectionTarget::Shared(resource) if resource.kind == SharedResourceKind::Instance => Some(resource.clone()),
        CollectionTarget::Database(database)
            if database.engine == culprit_core::engine_ids::MSSQL && source.source == MSSQL_DATABASE_EVENTS_SOURCE =>
        {
            None
        }
        _ => return Err(DeliveryProblem::UnsupportedSchema.error()),
    };
    Ok((native, resource))
}

/// Only exact declared operational rows from this authenticated capture are admitted. Current sessions and
/// neighboring captures are never consulted to fill missing query, resource-owner or native-clock information.
pub fn native_failures(capture: &EvidenceCapture) -> Result<CollectedRetainedFailureAnalysis> {
    native_failures_impl(capture, None)
}

pub fn native_failures_in(
    capture: &EvidenceCapture,
    roster: &culprit_core::Roster,
) -> Result<CollectedRetainedFailureAnalysis> {
    native_failures_impl(capture, Some(roster))
}

fn native_failures_impl(
    capture: &EvidenceCapture,
    roster: Option<&culprit_core::Roster>,
) -> Result<CollectedRetainedFailureAnalysis> {
    if !capture.families().contains(&EvidenceFamily::OperationalSamples) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    native_failures_target(capture.source())?;
    let original = capture.verified_original()?;
    let report = native_failures_from_original_impl(&original, roster)?;
    Ok(CollectedRetainedFailureAnalysis { context: crate::collected_context::from_capture(capture), report })
}

pub fn native_failures_from_original(
    original: &dyn culprit_evidence::original_projection::OriginalProjection<NativeProjection>,
) -> Result<culprit_core::RetainedFailureReport> {
    native_failures_from_original_impl(original, None)
}

fn native_failures_from_original_impl(
    original: &dyn culprit_evidence::original_projection::OriginalProjection<NativeProjection>,
    roster: Option<&culprit_core::Roster>,
) -> Result<culprit_core::RetainedFailureReport> {
    let source = original.source();
    let (native, resource) = native_failures_target(source)?;
    if !original.selected_streams().any(|stream| stream == TelemetryStream::OperationalSamples) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    if !source.target.is_valid() || !native.is_valid() {
        return Err(locate_error!(invalid()));
    }
    let [coverage] = native.sources.as_slice() else {
        return Err(locate_error!(invalid()));
    };
    let mut observations = Vec::new();
    for record in original.records() {
        let TelemetryRecord::Operational(observation) = &record.row().record else {
            return Err(locate_error!(invalid()));
        };
        if !observation.is_valid() || !native.sources.iter().any(|entry| entry.source == observation.source) {
            return Err(locate_error!(invalid()));
        }
        if observation.source != coverage.source {
            continue;
        }
        observations.push(observation.clone());
    }
    let source_outcome = read_outcome(coverage, observations.len(), original.is_read_complete())?;
    let engine = match roster {
        Some(roster) => {
            let rows = || original.records().iter().map(|record| record.row());
            culprit_evidence::original_projection::validate_native_records(source, rows())?;
            culprit_evidence::original_projection::admit_records_in(source, rows(), roster)?;
            roster.require(&source.target.engine())?.id()
        }
        None => source.target.engine(),
    };
    let evidence = culprit_core::facts::EngineFact::native_failures_from_observations(
        engine,
        coverage.source.clone(),
        native.observed_from.clone(),
        native.observed_until.clone(),
        resource,
        &observations,
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let mut report = culprit_checks::native_failures::explain(&evidence, Some(&source_outcome))?;
    report.qualify_incident_input(source);
    Ok(report)
}

fn invalid() -> culprit_core::Error {
    DeliveryProblem::Integrity.error()
}

fn admit_selected(capture: &EvidenceCapture, roster: &culprit_core::Roster) -> Result<()> {
    admit_captures_in(std::iter::once(capture), roster)
}

/// Admit the selected captures as one operation after selection, before presentation.
pub fn admit_captures_in<'a>(
    captures: impl IntoIterator<Item = &'a EvidenceCapture>,
    roster: &culprit_core::Roster,
) -> Result<()> {
    let mut owners = culprit_evidence::original_projection::OriginalOwners::default();
    for capture in captures {
        owners.include(capture.source(), capture.records().iter().map(|row| row.row()))?;
    }
    owners.admit(roster)
}

/// Project the selected operational original with the same registered meaning used by retained analysis.
pub fn explain_operational_in(
    capture: &EvidenceCapture,
    kind: culprit_core::LocalCaptureAnalysisKind,
    roster: &Roster,
    meaning: &crate::collected_evidence::native_operations::NativeMeaning,
) -> Result<(culprit_core::collected_analysis::CollectedEvidenceContext, culprit_core::LocalSnapshotReport)> {
    let (context, original) = crate::collected_context::verified_in(capture, roster)?;
    let owner = roster.require(&original.source().target.engine())?;
    let read = crate::original_projection::operational_read(original)?;
    let report = crate::operational_reports::explain_with_meaning(kind, &read, owner, meaning)?;
    Ok((context, report))
}

mod query_store_definitions;

mod session_census;
mod storage;
pub use session_census::session_census;
pub use storage::storage;

pub use group_replication::group_replication;
use mysql::group_replication;

pub use galera::galera;
use mysql::galera;

use mssql::pool_settings;
pub use pool_settings::pool_settings;

pub use managed_instance_resources::managed_instance_resources;
use mssql::managed_instance_resources;

pub use index_configuration::index_configuration;
use mssql::index_configuration;

pub use indexed_views::indexed_views;
use mssql::indexed_views;
