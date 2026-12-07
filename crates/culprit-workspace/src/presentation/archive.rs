//! Shared interpretation and public presentation of selected archive originals.
use super::{native, waits::wire};
use crate::{
    collected_resources as resources,
    evidence::{
        EvidenceService,
        capture::{ReadCaptures, ReadPlan},
    },
};
use culprit_core::{
    NativeRuntimePopulationCatalog, Result, format, t,
    telemetry::{DeliveryProblem, NativeIdentity},
};
use culprit_model::disclosure::SqlDisclosure;
use culprit_warehouse::evidence::Analysis;

/// A host chooses the bounded representation. Only its selected projection is evaluated.
pub trait EvidencePresenter {
    fn emit(&mut self, value: &impl serde::Serialize, human: impl FnOnce() -> String) -> Result<()>;
    fn emit_projected(
        &mut self,
        project: impl FnOnce() -> Result<serde_json::Value>,
        human: impl FnOnce() -> String,
    ) -> Result<()>;
    fn emit_section(
        &mut self,
        context: &culprit_core::collected_analysis::CollectedEvidenceContext,
        report: impl FnOnce() -> serde_json::Value,
        human: impl FnOnce() -> String,
    ) -> Result<()> {
        self.emit_projected(|| Ok(wire::collected_section(context, report())), human)
    }
}

pub fn present_captures(
    service: &EvidenceService,
    plan: &ReadPlan,
    captures: ReadCaptures,
    output: &mut impl EvidencePresenter,
) -> Result<bool> {
    let analysis = plan.analysis;
    let complete = captures.is_read_complete();
    // The scoped interpreters qualify their exact resource and companion contracts before admission.
    // The remaining arms use the fully selected receipts here so no saved renderer can bypass the roster.
    match analysis {
        Some(
            Analysis::SourceOverhead
            | Analysis::IncidentHistory
            | Analysis::Queries
            | Analysis::Blocking
            | Analysis::MemoryFailures
            | Analysis::NativeFailures
            | Analysis::RequestMemory
            | Analysis::SessionMemory
            | Analysis::PageWaits
            | Analysis::TaskSpace
            | Analysis::StatementWork
            | Analysis::CachedPlans
            | Analysis::Compilation
            | Analysis::MaintenanceBlocking
            | Analysis::Jobs
            | Analysis::Replication
            | Analysis::WaitCounters
            | Analysis::DatabaseProperties
            | Analysis::PerformanceCounters,
        ) => {}
        _ => resources::admit_captures_in(captures.iter(), service.roster())?,
    }
    let ReadCaptures { capture, activity, baseline, blocking, definitions } = captures;
    match analysis {
        None => {
            output.emit(&capture, || read_summary(capture.range_id(), capture.records().len(), capture.gaps().len()))?
        }
        Some(Analysis::SourceOverhead) => return Err(DeliveryProblem::InvalidContract.error()),
        Some(Analysis::IncidentHistory) => {
            let analysis = resources::incident_history_in(&capture, service.roster())?;
            output.emit(&analysis, || native::incident_history(&analysis.report))?;
        }
        Some(Analysis::Queries) => {
            let catalog = capture.source().query_history().and_then(|history| history.population_catalog.as_ref());
            let population = resolve_population(catalog, plan.population.as_ref())?;
            let analysis = crate::collected_evidence::analyze_in(
                &capture,
                population.as_ref(),
                service.pipeline(),
                service.roster(),
            )?;
            output.emit(&analysis, || native::queries(&analysis))?;
        }
        Some(Analysis::MemoryFailures) => {
            let analysis = resources::memory_failures_in(&capture, service.roster())?;
            output.emit(&analysis, || native::retained(&analysis.report))?;
        }
        Some(Analysis::Blocking) => {
            let analysis = resources::blocking_in(&capture, service.roster())?;
            output.emit(&analysis, || native::blocking(&analysis.report))?;
        }
        Some(Analysis::NativeFailures) => {
            let analysis = resources::native_failures_in(&capture, service.roster())?;
            output.emit(&analysis, || native::retained(&analysis.report))?;
        }
        Some(Analysis::RequestMemory) => {
            let analysis = resources::request_memory_in(&capture, service.roster())?;
            output.emit(&analysis, || native::participants(&analysis.report))?;
        }
        Some(Analysis::SessionMemory) => {
            let analysis = resources::session_memory_in(&capture, service.roster())?;
            output.emit(&analysis, || native::participants(&analysis.report))?;
        }
        Some(Analysis::PageWaits) => {
            let analysis = resources::page_waits_in(&capture, activity.as_ref(), service.roster())?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::page_waits_value(&analysis.report, policy),
                || native::page_waits(&analysis.report),
            )?;
        }
        Some(Analysis::PageWaitWriters) => {
            let analysis = resources::page_wait_writers(&capture, service.roster())?;
            output.emit(&analysis, || native::page_wait_writers(&analysis.report))?;
        }
        Some(Analysis::PageTaskHolders) => {
            let analysis = resources::page_task_holders(&capture)?;
            output.emit(&analysis, || native::page_task_holders(&analysis.report))?;
        }
        Some(Analysis::TaskSpace) => {
            let analysis = resources::task_space_in(&capture, service.roster())?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::task_space_value(&analysis.report, policy),
                || native::task_space(&analysis.report),
            )?;
        }
        Some(Analysis::StatementWork) => {
            let analysis = resources::statement_work_in(&capture, service.roster())?;
            output.emit_projected(
                || wire::statement_work::collected(&analysis),
                || native::statement_work(&analysis.report),
            )?;
        }
        Some(Analysis::CompletedSpills) => {
            let analysis = resources::completed_spills(&capture, definitions.as_ref())?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_projected(
                || {
                    let report = wire::completed_spills::value(&analysis.report, policy)?;
                    let mut reply = wire::collected_section(&analysis.context, report);
                    if let Some(context) = &analysis.definition_context {
                        reply["definition_context"] = wire::collected_context(context);
                    }
                    Ok(reply)
                },
                || native::completed_spills(&analysis.report),
            )?;
        }
        Some(Analysis::RuntimeFragments) => {
            let report = resources::query_runtime_fragments(&capture)?;
            let fragment = crate::presentation::query_history::Fragment::Runtime(&report);
            output.emit(&fragment.public_json()?, || native::query_history_fragment(fragment))?;
        }
        Some(Analysis::QueryWaitFragments) => {
            let report = resources::query_wait_fragments(&capture)?;
            let fragment = crate::presentation::query_history::Fragment::Waits(&report);
            output.emit(&fragment.public_json()?, || native::query_history_fragment(fragment))?;
        }
        Some(Analysis::PageServerReads) => {
            let analysis = resources::page_server_reads(&capture, definitions.as_ref())?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_projected(
                || wire::page_server_reads::collected(&analysis, policy),
                || native::collected_page_server_reads(&analysis),
            )?;
        }
        Some(Analysis::StatementGrants) => {
            let analysis = resources::statement_grants(&capture)?;
            output.emit(&analysis, || native::statement_grants(&analysis.report))?;
        }
        Some(Analysis::CacheEntryMemory) => {
            let analysis = resources::cache_entry_memory(&capture, baseline.as_ref())?;
            output.emit(&analysis, || native::cache_entry_memory(&analysis.report))?;
        }
        Some(Analysis::RuntimeDistributions) => {
            let analysis = resources::runtime_distributions(&capture)?;
            output.emit(&analysis, || native::runtime_distributions(&analysis.report))?;
        }
        Some(Analysis::CachedPlans) => {
            let analysis = resources::cached_plans_in(&capture, service.roster())?;
            output.emit(&analysis, || native::cached_plans(&analysis.report))?;
        }
        Some(Analysis::Compilation) => {
            let analysis =
                resources::compilation_in(&capture, baseline.as_ref(), definitions.as_ref(), service.roster())?;
            output.emit_projected(
                || {
                    let owner = service.roster().require(&analysis.context.source.target.engine())?;
                    let report = wire::compilation_value(&analysis.report, SqlDisclosure::redacted(owner.grammar()))?;
                    let mut reply = wire::collected_section(&analysis.context, report);
                    if let Some(context) = &analysis.baseline_context {
                        reply["baseline_context"] = wire::collected_context(context);
                    }
                    if let Some(context) = &analysis.definition_context {
                        reply["definition_context"] = wire::collected_context(context);
                    }
                    Ok(reply)
                },
                || native::collected_compilation(&analysis),
            )?;
        }
        Some(Analysis::CompilerAdmission) => {
            let analysis = resources::compiler_admission(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::compiler_admission_value(&analysis.report, policy),
                || native::compiler_admission(&analysis.report),
            )?;
        }
        Some(Analysis::Maintenance) => {
            let analysis = resources::maintenance(&capture, service.roster())?;
            output.emit(&analysis, || native::maintenance(&analysis.report))?;
        }
        Some(Analysis::MaintenanceProgress) => {
            let analysis = resources::maintenance_progress(&capture)?;
            output.emit(&analysis, || native::maintenance_progress(&analysis.report))?;
        }
        Some(Analysis::MaintenanceBlocking) => {
            let blocking = blocking.as_ref().ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
            let analysis = resources::maintenance_blocking_in(&capture, blocking, service.roster())?;
            output.emit(&analysis, || native::maintenance_blocking(&analysis.report))?;
        }
        Some(Analysis::CurrentRequestWork) => {
            let analysis = resources::current_request_work(&capture)?;
            output.emit(&analysis, || native::current_request_work(&analysis.report))?;
        }
        Some(Analysis::Jobs) => {
            let analysis = resources::jobs_in(&capture, service.roster())?;
            output.emit_projected(
                || {
                    Ok(serde_json::json!({
                        "context": analysis.context,
                        "section": culprit_model::presentation::section::public_jobs(&analysis.section),
                        "execution_assessment": analysis.report.executions.assessment,
                        "read_bounds": {
                            "from": analysis.report.context.observed_from,
                            "until": analysis.report.context.observed_until,
                        },
                    }))
                },
                || native::archived_jobs(&analysis),
            )?;
        }
        Some(Analysis::Replication) => {
            let analysis = resources::replication_in(&capture, service.roster())?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::replication_value(&analysis.report, policy),
                || native::replication(&analysis.report),
            )?;
        }
        Some(Analysis::WaitCounters) => {
            let analysis = resources::wait_counters_in(&capture, service.roster())?;
            output.emit_section(
                &analysis.context,
                || wire::wait_counters::value(&analysis.report),
                || native::wait_counters(&analysis.report),
            )?;
        }
        Some(Analysis::SessionCensus) => {
            let analysis = resources::session_census(&capture)?;
            output.emit(&analysis, || native::session_census(&analysis.report))?;
        }
        Some(Analysis::Storage) => {
            let analysis = resources::storage(&capture)?;
            output.emit(&analysis, || native::storage(&analysis.report))?;
        }
        Some(Analysis::ManagedInstanceResources) => {
            let analysis = resources::managed_instance_resources(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::managed_instance_resources::value(&analysis.report, policy),
                || native::managed_instance_resources(&analysis.report),
            )?;
        }
        Some(Analysis::InstanceResources) => {
            let analysis = resources::instance_resources(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::instance_resources::value(&analysis.report, policy),
                || native::instance_resources(&analysis.report),
            )?;
        }
        Some(Analysis::IndexedViews) => {
            let analysis = resources::indexed_views(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::indexed_views::value(&analysis.report, policy),
                || native::indexed_views(&analysis.report),
            )?;
        }
        Some(Analysis::IndexConfiguration) => {
            let analysis = resources::index_configuration(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::index_configuration::value(&analysis.report, policy),
                || native::index_configuration(&analysis.report),
            )?;
        }
        Some(Analysis::TableTemporal) => {
            let analysis = resources::table_temporal(&capture)?;
            output.emit(&analysis, || native::table_temporal(&analysis.report))?;
        }
        Some(Analysis::TableFullText) => {
            let analysis = resources::table_full_text(&capture)?;
            output.emit(&analysis, || native::table_full_text(&analysis.report))?;
        }
        Some(Analysis::DatabaseProperties) => {
            let analysis = resources::database_properties_in(&capture, service.roster())?;
            output.emit(&analysis, || native::database_properties(&analysis.report))?;
        }
        Some(Analysis::MemoryClerks) => {
            let analysis = resources::memory_clerks(&capture)?;
            output.emit(&analysis, || native::memory_clerks(&analysis.report))?;
        }
        Some(Analysis::GroupReplication) => {
            let analysis = resources::group_replication(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::member_replication::value(analysis.report.public_view(), policy),
                || native::member_replication(analysis.report.public_view()),
            )?;
        }
        Some(Analysis::PoolSettings) => {
            let analysis = resources::pool_settings(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::pool_settings::value(&analysis.report, policy),
                || native::pool_settings(&analysis.report),
            )?;
        }
        Some(Analysis::Galera) => {
            let analysis = resources::galera(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::member_replication::value(analysis.report.public_view(), policy),
                || native::member_replication(analysis.report.public_view()),
            )?;
        }
        Some(Analysis::TableMemory) => {
            let analysis = resources::table_memory(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::table_memory::value(&analysis.report, policy),
                || native::table_memory(&analysis.report),
            )?;
        }
        Some(Analysis::ColumnstoreRowgroups) => {
            let analysis = resources::columnstore_rowgroups(&capture)?;
            output.emit(&analysis, || native::columnstore_rowgroups(&analysis.report))?;
        }
        Some(Analysis::FullTextPopulations) => {
            let analysis = resources::full_text_populations(&capture)?;
            output.emit(&analysis, || native::full_text_populations(&analysis.report))?;
        }
        Some(Analysis::BackupHistory) => {
            let analysis = resources::backup_history(&capture)?;
            output.emit(&analysis, || native::backup_history(&analysis.report))?;
        }
        Some(Analysis::ChangeFeed) => {
            let analysis = resources::change_feed(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::change_capture::value(analysis.report.as_ref().into(), policy),
                || native::change_feed(&analysis.report),
            )?;
        }
        Some(Analysis::Cdc) => {
            let analysis = resources::cdc(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::change_capture::value(analysis.report.as_ref().into(), policy),
                || native::cdc(&analysis.report),
            )?;
        }
        Some(Analysis::TempdbMetadataMemory) => {
            let analysis = resources::tempdb_metadata_memory(&capture)?;
            output.emit(&analysis, || native::tempdb_metadata_memory(&analysis.report))?;
        }
        Some(Analysis::PerformanceCounters) => {
            let analysis = resources::performance_counters_in(&capture, service.roster())?;
            output.emit_section(
                &analysis.context,
                || wire::performance_counters::value(&analysis.report),
                || native::performance_counters(&analysis.report),
            )?;
        }
        Some(Analysis::CounterRatios) => {
            let analysis = resources::counter_ratios(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::counter_ratios::value(&analysis.report),
                || native::counter_ratios(&analysis.report),
            )?;
        }
        Some(Analysis::HyperscaleLogComponents) => {
            let analysis = resources::hyperscale_log_components(&capture)?;
            output.emit(&analysis, || native::hyperscale_log_components(&analysis.report))?;
        }
        Some(Analysis::ConfiguredLogRates) => {
            let analysis = resources::configured_log_rates(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::configured_log_rates::value(&analysis.report),
                || native::configured_log_rates(&analysis.report),
            )?;
        }
        Some(Analysis::ConnectionOutcomes) => {
            let analysis = resources::connection_outcomes(&capture)?;
            output.emit_projected(
                || {
                    let report = wire::connection_outcomes::value(&analysis.report, &analysis.context.range_id)?;
                    Ok(wire::collected_section(&analysis.context, report))
                },
                || native::connection_outcomes(&analysis.report),
            )?;
        }
        Some(Analysis::Tuning) => {
            let analysis = resources::tuning(&capture)?;
            output.emit(&analysis, || native::tuning(&analysis.report))?;
        }
        Some(Analysis::Cleanup) => {
            let analysis = resources::cleanup(&capture)?;
            let owner = service.roster().require(&analysis.context.source.target.engine())?;
            let policy = SqlDisclosure::redacted(owner.grammar());
            output.emit_section(
                &analysis.context,
                || wire::cleanup_value(&analysis.report, policy),
                || native::cleanup(&analysis.report),
            )?;
        }
    }
    Ok(complete)
}
pub fn present_source_overhead(
    metadata: &culprit_core::evidence::EvidenceCaptureMetadata,
    roster: &culprit_core::Roster,
    output: &mut impl EvidencePresenter,
) -> Result<bool> {
    let complete = metadata.is_read_complete();
    let analysis = resources::source_overhead_in(metadata, roster)?;
    output.emit(&analysis, || native::collected_source_overhead(&analysis))?;
    Ok(complete)
}

/// Unqualified IDs select an exact captured identity only when its native ID is unambiguous; labels and native properties
/// never supply missing qualifiers. The immutable archive read, including all row proofs, remains unchanged.
pub fn resolve_population(
    catalog: Option<&NativeRuntimePopulationCatalog>,
    requested: Option<&NativeIdentity>,
) -> Result<Option<NativeIdentity>> {
    let Some(requested) = requested else { return Ok(None) };
    let missing = || culprit_core::Error::invalid(t!("evidence.cli.population_missing", id = &requested.id));
    let catalog = catalog.filter(|catalog| catalog.is_valid()).ok_or_else(missing)?;
    let mut matches = catalog.populations.iter().filter(|population| population.identity.id == requested.id);
    let selected = matches.next().ok_or_else(missing)?;
    if matches.next().is_some() {
        return Err(culprit_core::Error::invalid(t!("evidence.cli.population_ambiguous", id = &requested.id)));
    }
    Ok(Some(selected.identity.clone()))
}

pub fn read_summary(range: &str, rows: usize, gaps: usize) -> String {
    t!("evidence.cli.read_summary", range = range, rows = format::count(rows as f64), gaps = format::count(gaps as f64))
}
