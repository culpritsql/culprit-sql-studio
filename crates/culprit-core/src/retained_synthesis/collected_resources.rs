//! Authenticated resource observations need neither a live provider nor invented query ownership.
use crate::evidence::EvidenceCapture;
use crate::evidence::NativeProjection;
use crate::retained_synthesis::remap_integrity;
use crate::{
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
pub use blocking::blocking_in;
pub use mssql::backup_history::backup_history;
pub use mssql::cache_entry_memory::cache_entry_memory;
#[cfg(any(test, feature = "test-support"))]
pub use mssql::cached_plans::{cached_plans, explain_cached_plan_original};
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
pub fn catalog_section_in(capture: &EvidenceCapture, roster: &Roster) -> Result<crate::GenericSection> {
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
            if culprit_mssql::native_failures::extended_events::owns_database_events(database, &source.source) =>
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
    roster: &crate::Roster,
) -> Result<CollectedRetainedFailureAnalysis> {
    native_failures_impl(capture, Some(roster))
}

fn native_failures_impl(
    capture: &EvidenceCapture,
    roster: Option<&crate::Roster>,
) -> Result<CollectedRetainedFailureAnalysis> {
    if !capture.families().contains(&EvidenceFamily::OperationalSamples) {
        return Err(DeliveryProblem::UnsupportedSchema.error());
    }
    native_failures_target(capture.source())?;
    let original = capture.verified_original()?;
    let report = native_failures_from_original_impl(&original, roster)?;
    Ok(CollectedRetainedFailureAnalysis {
        context: crate::retained_synthesis::collected_context::from_capture(capture),
        report,
    })
}

pub fn native_failures_from_original(
    original: &dyn culprit_evidence::original_projection::OriginalProjection<NativeProjection>,
) -> Result<crate::RetainedFailureReport> {
    native_failures_from_original_impl(original, None)
}

fn native_failures_from_original_impl(
    original: &dyn culprit_evidence::original_projection::OriginalProjection<NativeProjection>,
    roster: Option<&crate::Roster>,
) -> Result<crate::RetainedFailureReport> {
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
    let evidence = crate::facts::EngineFact::native_failures_from_observations(
        engine,
        coverage.source.clone(),
        native.observed_from.clone(),
        native.observed_until.clone(),
        resource,
        &observations,
    )
    .map_err(|cause| remap_integrity(&cause, |error| locate_error!(error)))?;
    let mut report = culprit_core::analysis::native_failures::explain(&evidence, Some(&source_outcome))?;
    report.qualify_incident_input(source);
    Ok(report)
}

fn invalid() -> crate::Error {
    DeliveryProblem::Integrity.error()
}

fn admit_selected(capture: &EvidenceCapture, roster: &crate::Roster) -> Result<()> {
    admit_captures_in(std::iter::once(capture), roster)
}

/// Admit the selected captures as one operation after selection, before presentation.
pub fn admit_captures_in<'a>(
    captures: impl IntoIterator<Item = &'a EvidenceCapture>,
    roster: &crate::Roster,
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
    kind: crate::LocalCaptureAnalysisKind,
    roster: &Roster,
    meaning: &crate::retained_synthesis::collected_evidence::native_operations::NativeMeaning,
) -> Result<(crate::collected_analysis::CollectedEvidenceContext, crate::LocalSnapshotReport)> {
    let (context, original) = crate::retained_synthesis::collected_context::verified_in(capture, roster)?;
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
