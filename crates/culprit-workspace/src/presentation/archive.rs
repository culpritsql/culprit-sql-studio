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
    collected_analysis::CollectedEvidenceContext, evidence::EvidenceCapture,
    retained_synthesis::report_parts::ReportPartsBuilder,
};
use culprit_model::{Roster, disclosure::SqlDisclosure};
use culprit_model::{error::Result, error_detail::DeliveryProblem, format, identity::NativeIdentity, t};
use culprit_protocol::runtime_population::NativeRuntimePopulationCatalog;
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
        context: &CollectedEvidenceContext,
        report: impl FnOnce() -> serde_json::Value,
        human: impl FnOnce() -> String,
    ) -> Result<()> {
        self.emit_projected(|| Ok(wire::collected_section(context, report())), human)
    }
}

mod activity;
mod capacity;
mod catalog;
mod change;
mod operations;
mod queries;

pub fn present_captures(
    service: &EvidenceService,
    plan: &ReadPlan,
    captures: ReadCaptures,
    output: &mut impl EvidencePresenter,
) -> Result<bool> {
    present_selected(plan, &captures, service.roster(), service.pipeline(), output)?;
    Ok(captures.is_read_complete())
}

fn present_selected(
    plan: &ReadPlan,
    captures: &ReadCaptures,
    roster: &Roster,
    pipeline: &dyn ReportPartsBuilder,
    output: &mut impl EvidencePresenter,
) -> Result<()> {
    captures.prepare_analysis(plan, roster)?;
    let mut view = CaptureView { capture: &captures.capture, roster, output };
    match plan.analysis {
        None => view.original(),
        Some(Analysis::SourceOverhead) => Err(DeliveryProblem::InvalidContract.error()),
        Some(Analysis::Blocking) => view.blocking(),
        Some(Analysis::RequestMemory) => view.request_memory(),
        Some(Analysis::SessionMemory) => view.session_memory(),
        Some(Analysis::PageWaits) => view.page_waits(captures.activity.as_ref()),
        Some(Analysis::PageWaitWriters) => view.page_wait_writers(),
        Some(Analysis::PageTaskHolders) => view.page_task_holders(),
        Some(Analysis::TaskSpace) => view.task_space(),
        Some(Analysis::CurrentRequestWork) => view.current_request_work(),
        Some(Analysis::SessionCensus) => view.session_census(),
        Some(Analysis::Maintenance) => view.maintenance(),
        Some(Analysis::MaintenanceProgress) => view.maintenance_progress(),
        Some(Analysis::MaintenanceBlocking) => view.maintenance_blocking(captures.blocking.as_ref()),
        Some(Analysis::Queries) => view.queries(plan.population.as_ref(), pipeline),
        Some(Analysis::StatementWork) => view.statement_work(),
        Some(Analysis::CompletedSpills) => view.completed_spills(captures.definitions.as_ref()),
        Some(Analysis::RuntimeFragments) => view.runtime_fragments(),
        Some(Analysis::QueryWaitFragments) => view.query_wait_fragments(),
        Some(Analysis::PageServerReads) => view.page_server_reads(captures.definitions.as_ref()),
        Some(Analysis::StatementGrants) => view.statement_grants(),
        Some(Analysis::CacheEntryMemory) => view.cache_entry_memory(captures.baseline.as_ref()),
        Some(Analysis::RuntimeDistributions) => view.runtime_distributions(),
        Some(Analysis::CachedPlans) => view.cached_plans(),
        Some(Analysis::Compilation) => view.compilation(captures.baseline.as_ref(), captures.definitions.as_ref()),
        Some(Analysis::CompilerAdmission) => view.compiler_admission(),
        Some(Analysis::IncidentHistory) => view.incident_history(),
        Some(Analysis::MemoryFailures) => view.memory_failures(),
        Some(Analysis::NativeFailures) => view.native_failures(),
        Some(Analysis::Jobs) => view.jobs(),
        Some(Analysis::Replication) => view.replication(),
        Some(Analysis::WaitCounters) => view.wait_counters(),
        Some(Analysis::GroupReplication) => view.group_replication(),
        Some(Analysis::Galera) => view.galera(),
        Some(Analysis::BackupHistory) => view.backup_history(),
        Some(Analysis::Tuning) => view.tuning(),
        Some(Analysis::Cleanup) => view.cleanup(),
        Some(Analysis::IndexedViews) => view.indexed_views(),
        Some(Analysis::IndexConfiguration) => view.index_configuration(),
        Some(Analysis::TableTemporal) => view.table_temporal(),
        Some(Analysis::TableFullText) => view.table_full_text(),
        Some(Analysis::DatabaseProperties) => view.database_properties(),
        Some(Analysis::TableMemory) => view.table_memory(),
        Some(Analysis::ColumnstoreRowgroups) => view.columnstore_rowgroups(),
        Some(Analysis::FullTextPopulations) => view.full_text_populations(),
        Some(Analysis::PoolSettings) => view.pool_settings(),
        Some(Analysis::Storage) => view.storage(),
        Some(Analysis::ManagedInstanceResources) => view.managed_instance_resources(),
        Some(Analysis::InstanceResources) => view.instance_resources(),
        Some(Analysis::MemoryClerks) => view.memory_clerks(),
        Some(Analysis::TempdbMetadataMemory) => view.tempdb_metadata_memory(),
        Some(Analysis::PerformanceCounters) => view.performance_counters(),
        Some(Analysis::CounterRatios) => view.counter_ratios(),
        Some(Analysis::HyperscaleLogComponents) => view.hyperscale_log_components(),
        Some(Analysis::ConfiguredLogRates) => view.configured_log_rates(),
        Some(Analysis::ConnectionOutcomes) => view.connection_outcomes(),
        Some(Analysis::ChangeFeed) => view.change_feed(),
        Some(Analysis::Cdc) => view.cdc(),
    }
}

/// A selected original and the roster that admitted its read plan. Scoped interpreters
/// qualify the original and its explicitly supplied companions before emitting anything.
struct CaptureView<'a, P> {
    capture: &'a EvidenceCapture,
    roster: &'a Roster,
    output: &'a mut P,
}

impl<P: EvidencePresenter> CaptureView<'_, P> {
    fn original(&mut self) -> Result<()> {
        let capture = self.capture;
        self.output.emit(capture, || read_summary(capture.range_id(), capture.records().len(), capture.gaps().len()))
    }

    fn redacted_section(
        &mut self,
        context: &CollectedEvidenceContext,
        report: impl FnOnce(SqlDisclosure) -> serde_json::Value,
        human: impl FnOnce() -> String,
    ) -> Result<()> {
        let owner = self.roster.require(&context.source.target.engine())?;
        self.output.emit_section(context, || report(SqlDisclosure::redacted(owner)), human)
    }

    fn redacted_projection(
        &mut self,
        context: &CollectedEvidenceContext,
        project: impl FnOnce(SqlDisclosure) -> Result<serde_json::Value>,
        human: impl FnOnce() -> String,
    ) -> Result<()> {
        let owner = self.roster.require(&context.source.target.engine())?;
        self.output.emit_projected(|| project(SqlDisclosure::redacted(owner)), human)
    }
}

pub fn present_source_overhead(
    metadata: &culprit_core::evidence::EvidenceCaptureMetadata,
    roster: &culprit_model::Roster,
    output: &mut impl EvidencePresenter,
) -> Result<bool> {
    let complete = metadata.is_read_complete();
    let analysis = resources::source_overhead_in(metadata, roster)?;
    output.emit(&analysis, || native::collected_source_overhead(&analysis))?;
    Ok(complete)
}

/// A qualified request must match the complete captured identity. An unqualified ID
/// selects a population only when unique. Labels and native properties never disambiguate it.
pub fn resolve_population(
    catalog: Option<&NativeRuntimePopulationCatalog>,
    requested: Option<&NativeIdentity>,
) -> Result<Option<NativeIdentity>> {
    let Some(requested) = requested else { return Ok(None) };
    let missing = || culprit_model::error::Error::invalid(t!("evidence.cli.population_missing", id = &requested.id));
    let catalog = catalog.filter(|catalog| catalog.is_valid()).ok_or_else(missing)?;
    let mut matches = catalog.populations.iter().filter(|population| {
        population.identity.id == requested.id
            && (requested.qualifiers.is_empty() || population.identity.qualifiers == requested.qualifiers)
    });
    let selected = matches.next().ok_or_else(missing)?;
    if matches.next().is_some() {
        return Err(culprit_model::error::Error::invalid(t!("evidence.cli.population_ambiguous", id = &requested.id)));
    }
    Ok(Some(selected.identity.clone()))
}

pub fn read_summary(range: &str, rows: usize, gaps: usize) -> String {
    t!("evidence.cli.read_summary", range = range, rows = format::count(rows as f64), gaps = format::count(gaps as f64))
}
