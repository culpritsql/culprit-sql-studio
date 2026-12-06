//! Archive investigation resolves only query and recovery profiles; source databases and delivery stay out of scope.
use crate::{
    bounded_output,
    output::{Format, Out},
};
use clap::{Args, Subcommand, ValueEnum};
use culprit_core::evidence::EvidenceCapture;
#[cfg(test)]
use culprit_core::telemetry::SourceObservation;
use culprit_core::{
    NativeRuntimePopulationCatalog, Result, format, t,
    telemetry::{DeliveryProblem, NativeIdentity, valid_digest},
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_model::disclosure::SqlDisclosure;
use culprit_read::cancellation::CollectionCancellation;
use culprit_warehouse::evidence::Analysis;
use culprit_workspace::evidence::EvidenceConfig;
use culprit_workspace::evidence::EvidenceRequest;
#[cfg(test)]
use culprit_workspace::evidence::EvidenceRuntime;
use culprit_workspace::evidence::{EvidenceService, RetainedBaseline, RetainedDefinition};
use culprit_workspace::presentation::{native, waits::wire};
use serde::Serialize;
use std::{io::Write, path::PathBuf};
mod selection;

#[derive(Subcommand)]
pub(crate) enum EvidenceCommand {
    #[command(about=culprit_core::t!("evidence.cli.read"))]
    Read(ReadArgs),
    #[command(about=culprit_core::t!("evidence.cli.analyze"))]
    Analyze(AnalyzeArgs),
}

#[derive(Args)]
pub(crate) struct ReadArgs {
    #[command(flatten)]
    common: CommonArgs,
    #[arg(long="family",value_enum,required=true,value_delimiter=',',help=culprit_core::t!("evidence.cli.family"))]
    families: Vec<Family>,
}
#[derive(Args)]
pub(crate) struct AnalyzeArgs {
    #[command(flatten)]
    common: CommonArgs,
    #[arg(long,value_parser=analysis_parser(),help=culprit_core::t!("evidence.cli.analysis"))]
    analysis: Analysis,
    #[arg(long, value_name="ID", value_parser=crate::parse_workload_population, help=culprit_core::t!("evidence.cli.workload_population"))]
    workload_population: Option<NativeIdentity>,
    #[arg(long,value_name="SHA256",help=culprit_core::t!("evidence.cli.activity_range"))]
    activity_range: Option<String>,
    #[arg(long,value_name="SHA256",help=culprit_core::t!("evidence.cli.compilation_baseline"))]
    compilation_baseline: Option<String>,
    #[arg(long,value_name="SHA256",help=culprit_core::t!("evidence.cli.cache_baseline"))]
    cache_baseline: Option<String>,
    #[arg(long,value_name="SHA256",help=culprit_core::t!("evidence.cli.blocking_range"))]
    blocking_range: Option<String>,
    #[arg(long,value_name="SHA256",help=culprit_core::t!("evidence.cli.definitions_range"))]
    definitions_range: Option<String>,
}

impl AnalyzeArgs {
    fn validate_selection(&self) -> Result<()> {
        if let Some(population) = &self.workload_population {
            if !population.is_valid() {
                return Err(culprit_core::Error::invalid(t!("cli.scan.workload_population_invalid")));
            }
            if self.analysis != Analysis::Queries {
                return Err(culprit_core::Error::invalid(t!("evidence.cli.population_queries_only")));
            }
        }
        if let Some(range) = &self.activity_range {
            if self.analysis != Analysis::PageWaits {
                return Err(culprit_core::Error::invalid(t!("evidence.cli.activity_page_waits_only")));
            }
            if !valid_digest(range) || range == &self.common.range {
                return Err(DeliveryProblem::InvalidContract.error());
            }
        }
        if let Some(range) = &self.compilation_baseline {
            if self.analysis != Analysis::Compilation {
                return Err(culprit_core::Error::invalid(t!("evidence.cli.compilation_baseline_only")));
            }
            if !valid_digest(range) || range == &self.common.range {
                return Err(DeliveryProblem::InvalidContract.error());
            }
        }
        if let Some(range) = &self.cache_baseline {
            if self.analysis != Analysis::CacheEntryMemory {
                return Err(culprit_core::Error::invalid(t!("evidence.cli.cache_baseline_only")));
            }
            if !valid_digest(range) || range == &self.common.range {
                return Err(DeliveryProblem::InvalidContract.error());
            }
        }
        if let Some(range) = &self.blocking_range {
            if self.analysis != Analysis::MaintenanceBlocking {
                return Err(culprit_core::Error::invalid(t!("evidence.cli.blocking_range_only")));
            }
            if !valid_digest(range) || range == &self.common.range {
                return Err(DeliveryProblem::InvalidContract.error());
            }
        } else if self.analysis == Analysis::MaintenanceBlocking {
            return Err(culprit_core::Error::invalid(t!("evidence.cli.maintenance_blocking_required")));
        }
        if let Some(range) = &self.definitions_range {
            if RetainedDefinition::for_analysis(self.analysis).is_none() {
                return Err(culprit_core::Error::invalid(t!("evidence.cli.definitions_only")));
            }
            if !valid_digest(range)
                || range == &self.common.range && self.analysis != Analysis::PageServerReads
                || self.compilation_baseline.as_ref() == Some(range)
                || self.cache_baseline.as_ref() == Some(range)
            {
                return Err(DeliveryProblem::InvalidContract.error());
            }
        }
        Ok(())
    }
}

#[derive(Args)]
struct CommonArgs {
    #[arg(long,value_name="FILE",help=culprit_core::t!("evidence.cli.config"))]
    config: PathBuf,
    #[arg(long,value_name="SHA256",help=culprit_core::t!("evidence.cli.range"))]
    range: String,
    #[command(flatten)]
    budget: Budget,
    #[arg(long,default_value_t=bounded_output::DEFAULT_JSON_BYTES,help=culprit_core::t!("evidence.cli.max_output_bytes"))]
    max_output_bytes: usize,
}
#[derive(Args)]
struct Budget {
    #[arg(long,default_value_t=EvidenceReadBudget::default().page_rows,help=culprit_core::t!("evidence.cli.page_rows"))]
    page_rows: u32,
    #[arg(long,default_value_t=EvidenceReadBudget::default().page_bytes,help=culprit_core::t!("evidence.cli.page_bytes"))]
    page_bytes: u32,
    #[arg(long,default_value_t=EvidenceReadBudget::default().max_rows,help=culprit_core::t!("evidence.cli.max_rows"))]
    max_rows: u32,
    #[arg(long,default_value_t=EvidenceReadBudget::default().max_queries,help=culprit_core::t!("evidence.cli.max_queries"))]
    max_queries: u32,
    #[arg(long,default_value_t=EvidenceReadBudget::default().max_bytes,help=culprit_core::t!("evidence.cli.max_bytes"))]
    max_bytes: u64,
    #[arg(long,default_value_t=EvidenceReadBudget::default().max_proof_bytes,help=culprit_core::t!("evidence.cli.max_proof_bytes"))]
    max_proof_bytes: u64,
    #[arg(long,default_value_t=EvidenceReadBudget::default().timeout_ms,help=culprit_core::t!("evidence.cli.timeout"))]
    timeout_ms: u32,
    #[arg(long,help=culprit_core::t!("evidence.cli.with_recovery_payloads"))]
    with_recovery_payloads: bool,
    #[arg(long,requires="with_recovery_payloads",help=culprit_core::t!("evidence.cli.max_recovery_objects", default=format::count(RecoveryPayloadBudget::default().max_objects as f64)))]
    max_recovery_objects: Option<u32>,
    #[arg(long,requires="with_recovery_payloads",help=culprit_core::t!("evidence.cli.max_recovery_bytes", default=format::digits(RecoveryPayloadBudget::default().max_bytes.to_string())))]
    max_recovery_bytes: Option<u64>,
}
impl Budget {
    fn read_budget(&self) -> EvidenceReadBudget {
        EvidenceReadBudget {
            page_rows: self.page_rows,
            page_bytes: self.page_bytes,
            max_rows: self.max_rows,
            max_queries: self.max_queries,
            max_bytes: self.max_bytes,
            max_proof_bytes: self.max_proof_bytes,
            timeout_ms: self.timeout_ms,
            recovery_payloads: self.with_recovery_payloads.then(|| {
                let defaults = RecoveryPayloadBudget::default();
                RecoveryPayloadBudget {
                    max_objects: self.max_recovery_objects.unwrap_or(defaults.max_objects),
                    max_bytes: self.max_recovery_bytes.unwrap_or(defaults.max_bytes),
                }
            }),
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
enum Family {
    WaitCounterSamples,
    ResourceSamples,
    OperationalSamples,
    ActivityObservations,
    ObjectDefinitions,
    TuningObservations,
    QueryDefinitions,
    PlanDefinitions,
    QueryRuntime,
    QueryWaits,
    ReplicationSamples,
    SettingObservations,
    DerivedIncidents,
    DerivedFindings,
    DerivedChanges,
    CollectorConnections,
}
impl From<Family> for EvidenceFamily {
    fn from(family: Family) -> Self {
        match family {
            Family::WaitCounterSamples => Self::WaitCounterSamples,
            Family::ResourceSamples => Self::ResourceSamples,
            Family::OperationalSamples => Self::OperationalSamples,
            Family::ActivityObservations => Self::ActivityObservations,
            Family::ObjectDefinitions => Self::ObjectDefinitions,
            Family::TuningObservations => Self::TuningObservations,
            Family::QueryDefinitions => Self::QueryDefinitions,
            Family::PlanDefinitions => Self::PlanDefinitions,
            Family::QueryRuntime => Self::QueryRuntime,
            Family::QueryWaits => Self::QueryWaits,
            Family::ReplicationSamples => Self::ReplicationSamples,
            Family::SettingObservations => Self::SettingObservations,
            Family::DerivedIncidents => Self::DerivedIncidents,
            Family::DerivedFindings => Self::DerivedFindings,
            Family::DerivedChanges => Self::DerivedChanges,
            Family::CollectorConnections => Self::CollectorConnections,
        }
    }
}

fn analysis_parser() -> impl clap::builder::TypedValueParser<Value = Analysis> {
    use clap::builder::TypedValueParser;
    clap::builder::PossibleValuesParser::new(Analysis::ALL.iter().map(|analysis| analysis.name()))
        .map(|name| Analysis::named(&name).expect("a parsed choice is in the warehouse catalog"))
}

impl CommonArgs {
    fn service(&self, roster: std::sync::Arc<culprit_core::Roster>) -> Result<EvidenceService> {
        culprit_workspace::evidence::builtin_runtime(roster).evidence(&EvidenceConfig::from_file(&self.config)?)
    }

    fn validate(&self, output: Format) -> Result<EvidenceReadBudget> {
        if !matches!(output, Format::Text | Format::Json) {
            return Err(culprit_core::Error::invalid(t!("evidence.cli.format")));
        }
        bounded_output::validate_json_limit(self.max_output_bytes)?;
        if !valid_digest(&self.range) {
            return Err(DeliveryProblem::InvalidContract.error());
        }
        let budget = self.budget.read_budget();
        budget.validate()?;
        Ok(budget)
    }

    fn request(&self, families: Vec<EvidenceFamily>, output: Format) -> Result<EvidenceRequest> {
        let request = EvidenceRequest { range_id: self.range.clone(), families, budget: self.validate(output)? };
        request.validate()?;
        Ok(request)
    }
}

pub(crate) async fn run(
    command: EvidenceCommand,
    out: &Out,
    roster: std::sync::Arc<culprit_core::Roster>,
) -> Result<u8> {
    let selection::EvidenceSelection { common, plan } = selection::EvidenceSelection::from_command(command)?;
    let analysis = plan.analysis;
    if analysis == Some(Analysis::SourceOverhead) {
        return source_overhead(&common, out, roster).await;
    }
    let request = common.request(plan.families.clone(), out.format())?;
    let service = common.service(roster)?;
    let cancellation = CollectionCancellation::default();
    let reading = read_captures(&service, &request, &plan.companions, &cancellation);
    let captures = crate::collection_shutdown::run(&cancellation, reading).await?;
    let mut stdout = std::io::stdout().lock();
    let mut output = EvidenceOutput { format: out.format(), limit: common.max_output_bytes, writer: &mut stdout };
    present_captures(&service, &plan, captures, &mut output)
}

fn present_captures(
    service: &EvidenceService,
    plan: &selection::ReadPlan,
    captures: ReadCaptures,
    output: &mut EvidenceOutput<'_>,
) -> Result<u8> {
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
        _ => culprit_workspace::collected_resources::admit_captures_in(captures.iter(), service.roster())?,
    }
    let ReadCaptures { capture, activity, baseline, blocking, definitions } = captures;
    match analysis {
        None => {
            output.emit(&capture, || read_summary(capture.range_id(), capture.records().len(), capture.gaps().len()))?
        }
        Some(Analysis::SourceOverhead) => return Err(DeliveryProblem::InvalidContract.error()),
        Some(Analysis::IncidentHistory) => {
            let analysis = culprit_workspace::collected_resources::incident_history_in(&capture, service.roster())?;
            output.emit(&analysis, || native::incident_history(&analysis.report))?;
        }
        Some(Analysis::Queries) => {
            let catalog = capture.source().query_history().and_then(|history| history.population_catalog.as_ref());
            let population = resolve_population(catalog, plan.population.as_ref())?;
            let analysis = culprit_workspace::collected_evidence::analyze_in(
                &capture,
                population.as_ref(),
                service.pipeline(),
                service.roster(),
            )?;
            output.emit(&analysis, || native::queries(&analysis))?;
        }
        Some(Analysis::MemoryFailures) => {
            let analysis = culprit_workspace::collected_resources::memory_failures_in(&capture, service.roster())?;
            output.emit(&analysis, || native::retained(&analysis.report))?;
        }
        Some(Analysis::Blocking) => {
            let analysis = culprit_workspace::collected_resources::blocking_in(&capture, service.roster())?;
            output.emit(&analysis, || native::blocking(&analysis.report))?;
        }
        Some(Analysis::NativeFailures) => {
            let analysis = culprit_workspace::collected_resources::native_failures_in(&capture, service.roster())?;
            output.emit(&analysis, || native::retained(&analysis.report))?;
        }
        Some(Analysis::RequestMemory) => {
            let analysis = culprit_workspace::collected_resources::request_memory_in(&capture, service.roster())?;
            output.emit(&analysis, || native::participants(&analysis.report))?;
        }
        Some(Analysis::SessionMemory) => {
            let analysis = culprit_workspace::collected_resources::session_memory_in(&capture, service.roster())?;
            output.emit(&analysis, || native::participants(&analysis.report))?;
        }
        Some(Analysis::PageWaits) => {
            let analysis =
                culprit_workspace::collected_resources::page_waits_in(&capture, activity.as_ref(), service.roster())?;
            output.emit_section(
                &analysis.context,
                || wire::page_waits_value(&analysis.report),
                || native::page_waits(&analysis.report),
            )?;
        }
        Some(Analysis::PageWaitWriters) => {
            let analysis = culprit_workspace::collected_resources::page_wait_writers(&capture, service.roster())?;
            output.emit(&analysis, || native::page_wait_writers(&analysis.report))?;
        }
        Some(Analysis::PageTaskHolders) => {
            let analysis = culprit_workspace::collected_resources::page_task_holders(&capture)?;
            output.emit(&analysis, || native::page_task_holders(&analysis.report))?;
        }
        Some(Analysis::TaskSpace) => {
            let analysis = culprit_workspace::collected_resources::task_space_in(&capture, service.roster())?;
            output.emit_section(
                &analysis.context,
                || wire::task_space_value(&analysis.report),
                || native::task_space(&analysis.report),
            )?;
        }
        Some(Analysis::StatementWork) => {
            let analysis = culprit_workspace::collected_resources::statement_work_in(&capture, service.roster())?;
            output.emit_projected(
                || wire::statement_work::collected(&analysis),
                || native::statement_work(&analysis.report),
            )?;
        }
        Some(Analysis::CompletedSpills) => {
            let analysis = culprit_workspace::collected_resources::completed_spills(&capture, definitions.as_ref())?;
            output.emit_projected(
                || {
                    let report = wire::completed_spills::value(&analysis.report)?;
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
            let report = culprit_workspace::collected_resources::query_runtime_fragments(&capture)?;
            let fragment = culprit_workspace::presentation::query_history::Fragment::Runtime(&report);
            output.emit(&fragment.public_json()?, || native::query_history_fragment(fragment))?;
        }
        Some(Analysis::QueryWaitFragments) => {
            let report = culprit_workspace::collected_resources::query_wait_fragments(&capture)?;
            let fragment = culprit_workspace::presentation::query_history::Fragment::Waits(&report);
            output.emit(&fragment.public_json()?, || native::query_history_fragment(fragment))?;
        }
        Some(Analysis::PageServerReads) => {
            let analysis = culprit_workspace::collected_resources::page_server_reads(&capture, definitions.as_ref())?;
            output.emit_projected(
                || wire::page_server_reads::collected(&analysis),
                || native::collected_page_server_reads(&analysis),
            )?;
        }
        Some(Analysis::StatementGrants) => {
            let analysis = culprit_workspace::collected_resources::statement_grants(&capture)?;
            output.emit(&analysis, || native::statement_grants(&analysis.report))?;
        }
        Some(Analysis::CacheEntryMemory) => {
            let analysis = culprit_workspace::collected_resources::cache_entry_memory(&capture, baseline.as_ref())?;
            output.emit(&analysis, || native::cache_entry_memory(&analysis.report))?;
        }
        Some(Analysis::RuntimeDistributions) => {
            let analysis = culprit_workspace::collected_resources::runtime_distributions(&capture)?;
            output.emit(&analysis, || native::runtime_distributions(&analysis.report))?;
        }
        Some(Analysis::CachedPlans) => {
            let analysis = culprit_workspace::collected_resources::cached_plans_in(&capture, service.roster())?;
            output.emit(&analysis, || native::cached_plans(&analysis.report))?;
        }
        Some(Analysis::Compilation) => {
            let analysis = culprit_workspace::collected_resources::compilation_in(
                &capture,
                baseline.as_ref(),
                definitions.as_ref(),
                service.roster(),
            )?;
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
            let analysis = culprit_workspace::collected_resources::compiler_admission(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::compiler_admission_value(&analysis.report),
                || native::compiler_admission(&analysis.report),
            )?;
        }
        Some(Analysis::Maintenance) => {
            let analysis = culprit_workspace::collected_resources::maintenance(&capture, service.roster())?;
            output.emit(&analysis, || native::maintenance(&analysis.report))?;
        }
        Some(Analysis::MaintenanceProgress) => {
            let analysis = culprit_workspace::collected_resources::maintenance_progress(&capture)?;
            output.emit(&analysis, || native::maintenance_progress(&analysis.report))?;
        }
        Some(Analysis::MaintenanceBlocking) => {
            let blocking = blocking.as_ref().ok_or_else(|| DeliveryProblem::InvalidContract.error())?;
            let analysis =
                culprit_workspace::collected_resources::maintenance_blocking_in(&capture, blocking, service.roster())?;
            output.emit(&analysis, || native::maintenance_blocking(&analysis.report))?;
        }
        Some(Analysis::CurrentRequestWork) => {
            let analysis = culprit_workspace::collected_resources::current_request_work(&capture)?;
            output.emit(&analysis, || native::current_request_work(&analysis.report))?;
        }
        Some(Analysis::Jobs) => {
            let analysis = culprit_workspace::collected_resources::jobs_in(&capture, service.roster())?;
            if output.format == Format::Json {
                let section = culprit_model::presentation::section::public_jobs(&analysis.section);
                output.emit(
                    &serde_json::json!({
                        "context": analysis.context,
                        "section": section,
                        "execution_assessment": analysis.report.executions.assessment,
                        "read_bounds": {
                            "from": analysis.report.context.observed_from,
                            "until": analysis.report.context.observed_until,
                        },
                    }),
                    String::new,
                )?;
            } else {
                output.line(&native::archived_jobs(&analysis))?;
            }
        }
        Some(Analysis::Replication) => {
            let analysis = culprit_workspace::collected_resources::replication_in(&capture, service.roster())?;
            output.emit_section(
                &analysis.context,
                || wire::replication_value(&analysis.report),
                || native::replication(&analysis.report),
            )?;
        }
        Some(Analysis::WaitCounters) => {
            let analysis = culprit_workspace::collected_resources::wait_counters_in(&capture, service.roster())?;
            output.emit_section(
                &analysis.context,
                || wire::wait_counters::value(&analysis.report),
                || native::wait_counters(&analysis.report),
            )?;
        }
        Some(Analysis::SessionCensus) => {
            let analysis = culprit_workspace::collected_resources::session_census(&capture)?;
            output.emit(&analysis, || native::session_census(&analysis.report))?;
        }
        Some(Analysis::Storage) => {
            let analysis = culprit_workspace::collected_resources::storage(&capture)?;
            output.emit(&analysis, || native::storage(&analysis.report))?;
        }
        Some(Analysis::ManagedInstanceResources) => {
            let analysis = culprit_workspace::collected_resources::managed_instance_resources(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::managed_instance_resources::value(&analysis.report),
                || native::managed_instance_resources(&analysis.report),
            )?;
        }
        Some(Analysis::InstanceResources) => {
            let analysis = culprit_workspace::collected_resources::instance_resources(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::instance_resources::value(&analysis.report),
                || native::instance_resources(&analysis.report),
            )?;
        }
        Some(Analysis::IndexedViews) => {
            let analysis = culprit_workspace::collected_resources::indexed_views(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::indexed_views::value(&analysis.report),
                || native::indexed_views(&analysis.report),
            )?;
        }
        Some(Analysis::IndexConfiguration) => {
            let analysis = culprit_workspace::collected_resources::index_configuration(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::index_configuration::value(&analysis.report),
                || native::index_configuration(&analysis.report),
            )?;
        }
        Some(Analysis::TableTemporal) => {
            let analysis = culprit_workspace::collected_resources::table_temporal(&capture)?;
            output.emit(&analysis, || native::table_temporal(&analysis.report))?;
        }
        Some(Analysis::TableFullText) => {
            let analysis = culprit_workspace::collected_resources::table_full_text(&capture)?;
            output.emit(&analysis, || native::table_full_text(&analysis.report))?;
        }
        Some(Analysis::DatabaseProperties) => {
            let analysis = culprit_workspace::collected_resources::database_properties_in(&capture, service.roster())?;
            output.emit(&analysis, || native::database_properties(&analysis.report))?;
        }
        Some(Analysis::MemoryClerks) => {
            let analysis = culprit_workspace::collected_resources::memory_clerks(&capture)?;
            output.emit(&analysis, || native::memory_clerks(&analysis.report))?;
        }
        Some(Analysis::GroupReplication) => {
            let analysis = culprit_workspace::collected_resources::group_replication(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::member_replication::value(analysis.report.public_view()),
                || native::member_replication(analysis.report.public_view()),
            )?;
        }
        Some(Analysis::PoolSettings) => {
            let analysis = culprit_workspace::collected_resources::pool_settings(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::pool_settings::value(&analysis.report),
                || native::pool_settings(&analysis.report),
            )?;
        }
        Some(Analysis::Galera) => {
            let analysis = culprit_workspace::collected_resources::galera(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::member_replication::value(analysis.report.public_view()),
                || native::member_replication(analysis.report.public_view()),
            )?;
        }
        Some(Analysis::TableMemory) => {
            let analysis = culprit_workspace::collected_resources::table_memory(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::table_memory::value(&analysis.report),
                || native::table_memory(&analysis.report),
            )?;
        }
        Some(Analysis::ColumnstoreRowgroups) => {
            let analysis = culprit_workspace::collected_resources::columnstore_rowgroups(&capture)?;
            output.emit(&analysis, || native::columnstore_rowgroups(&analysis.report))?;
        }
        Some(Analysis::FullTextPopulations) => {
            let analysis = culprit_workspace::collected_resources::full_text_populations(&capture)?;
            output.emit(&analysis, || native::full_text_populations(&analysis.report))?;
        }
        Some(Analysis::BackupHistory) => {
            let analysis = culprit_workspace::collected_resources::backup_history(&capture)?;
            output.emit(&analysis, || native::backup_history(&analysis.report))?;
        }
        Some(Analysis::ChangeFeed) => {
            let analysis = culprit_workspace::collected_resources::change_feed(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::change_capture::value(analysis.report.as_ref().into()),
                || native::change_feed(&analysis.report),
            )?;
        }
        Some(Analysis::Cdc) => {
            let analysis = culprit_workspace::collected_resources::cdc(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::change_capture::value(analysis.report.as_ref().into()),
                || native::cdc(&analysis.report),
            )?;
        }
        Some(Analysis::TempdbMetadataMemory) => {
            let analysis = culprit_workspace::collected_resources::tempdb_metadata_memory(&capture)?;
            output.emit(&analysis, || native::tempdb_metadata_memory(&analysis.report))?;
        }
        Some(Analysis::PerformanceCounters) => {
            let analysis = culprit_workspace::collected_resources::performance_counters_in(&capture, service.roster())?;
            output.emit_section(
                &analysis.context,
                || wire::performance_counters::value(&analysis.report),
                || native::performance_counters(&analysis.report),
            )?;
        }
        Some(Analysis::CounterRatios) => {
            let analysis = culprit_workspace::collected_resources::counter_ratios(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::counter_ratios::value(&analysis.report),
                || native::counter_ratios(&analysis.report),
            )?;
        }
        Some(Analysis::HyperscaleLogComponents) => {
            let analysis = culprit_workspace::collected_resources::hyperscale_log_components(&capture)?;
            output.emit(&analysis, || native::hyperscale_log_components(&analysis.report))?;
        }
        Some(Analysis::ConfiguredLogRates) => {
            let analysis = culprit_workspace::collected_resources::configured_log_rates(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::configured_log_rates::value(&analysis.report),
                || native::configured_log_rates(&analysis.report),
            )?;
        }
        Some(Analysis::ConnectionOutcomes) => {
            let analysis = culprit_workspace::collected_resources::connection_outcomes(&capture)?;
            output.emit_projected(
                || {
                    let report = wire::connection_outcomes::value(&analysis.report, &analysis.context.range_id)?;
                    Ok(wire::collected_section(&analysis.context, report))
                },
                || native::connection_outcomes(&analysis.report),
            )?;
        }
        Some(Analysis::Tuning) => {
            let analysis = culprit_workspace::collected_resources::tuning(&capture)?;
            output.emit(&analysis, || native::tuning(&analysis.report))?;
        }
        Some(Analysis::Cleanup) => {
            let analysis = culprit_workspace::collected_resources::cleanup(&capture)?;
            output.emit_section(
                &analysis.context,
                || wire::cleanup_value(&analysis.report),
                || native::cleanup(&analysis.report),
            )?;
        }
    }
    if !complete && output.format == Format::Text {
        output.line(&t!("evidence.cli.read_incomplete"))?;
    }
    Ok(if complete { 0 } else { 2 })
}

async fn source_overhead(common: &CommonArgs, out: &Out, roster: std::sync::Arc<culprit_core::Roster>) -> Result<u8> {
    let budget = common.validate(out.format())?;
    let service = common.service(roster)?;
    let cancellation = CollectionCancellation::default();
    let reading = async {
        let mut session = service.session(budget, &cancellation)?;
        session.read_metadata(&common.range).await
    };
    let metadata = crate::collection_shutdown::run(&cancellation, reading).await?;
    let mut stdout = std::io::stdout().lock();
    let mut output = EvidenceOutput { format: out.format(), limit: common.max_output_bytes, writer: &mut stdout };
    present_source_overhead(&metadata, service.roster(), &mut output)
}

fn present_source_overhead(
    metadata: &culprit_core::evidence::EvidenceCaptureMetadata,
    roster: &culprit_core::Roster,
    output: &mut EvidenceOutput<'_>,
) -> Result<u8> {
    let complete = metadata.is_read_complete();
    let analysis = culprit_workspace::collected_resources::source_overhead_in(metadata, roster)?;
    output.emit(&analysis, || native::collected_source_overhead(&analysis))?;
    if !complete && output.format == Format::Text {
        output.line(&t!("evidence.cli.read_incomplete"))?;
    }
    Ok(if complete { 0 } else { 2 })
}

async fn read_captures(
    service: &EvidenceService,
    request: &EvidenceRequest,
    companions: &selection::CompanionReadPlan,
    cancellation: &CollectionCancellation,
) -> Result<ReadCaptures> {
    let mut session = service.session(request.budget, cancellation)?;
    let capture = session.read(&request.range_id, &request.families).await?;
    let activity = if let Some(range) = &companions.activity {
        if culprit_core::PageWaitActivityEvidence::declared_parent(capture.source()).is_none() {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Some(session.read(range, &[EvidenceFamily::ActivityObservations]).await?)
    } else {
        None
    };
    let baseline_selection = match (&companions.compilation_baseline, &companions.cache_baseline) {
        (Some(range), None) => Some((range, RetainedBaseline::Compilation)),
        (None, Some(range)) => Some((range, RetainedBaseline::CacheEntryMemory)),
        (None, None) => None,
        (Some(_), Some(_)) => return Err(DeliveryProblem::InvalidContract.error()),
    };
    let baseline = if let Some((range, baseline)) = baseline_selection {
        baseline.check_primary(capture.source())?;
        Some(session.read(range, &[EvidenceFamily::OperationalSamples]).await?)
    } else {
        None
    };
    let blocking = if let Some(range) = &companions.blocking {
        if capture.source().observation.maintenance_progress_result().is_none() {
            return Err(DeliveryProblem::UnsupportedSchema.error());
        }
        Some(session.read(range, &[EvidenceFamily::ActivityObservations]).await?)
    } else {
        None
    };
    let definitions = if let Some(definitions) = &companions.definitions {
        definitions.kind.check_primary(capture.source())?;
        Some(session.read(&definitions.range, &[definitions.kind.family()]).await?)
    } else {
        None
    };
    Ok(ReadCaptures { capture, activity, baseline, blocking, definitions })
}

struct ReadCaptures {
    capture: EvidenceCapture,
    activity: Option<EvidenceCapture>,
    baseline: Option<EvidenceCapture>,
    blocking: Option<EvidenceCapture>,
    definitions: Option<EvidenceCapture>,
}

impl ReadCaptures {
    fn iter(&self) -> impl Iterator<Item = &EvidenceCapture> {
        std::iter::once(&self.capture)
            .chain(self.activity.iter())
            .chain(self.baseline.iter())
            .chain(self.blocking.iter())
            .chain(self.definitions.iter())
    }
    fn is_read_complete(&self) -> bool {
        self.iter().all(EvidenceCapture::is_read_complete)
    }
}

/// CLI IDs select an exact captured identity only when its native ID is unambiguous; labels and native properties
/// never supply missing qualifiers. The immutable archive read, including all row proofs, remains unchanged.
fn resolve_population(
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

fn read_summary(range: &str, rows: usize, gaps: usize) -> String {
    t!("evidence.cli.read_summary", range = range, rows = format::count(rows as f64), gaps = format::count(gaps as f64))
}
struct EvidenceOutput<'a> {
    format: Format,
    limit: usize,
    writer: &'a mut dyn Write,
}

impl EvidenceOutput<'_> {
    fn emit_section(
        &mut self,
        context: &culprit_core::collected_analysis::CollectedEvidenceContext,
        report: impl FnOnce() -> serde_json::Value,
        human: impl FnOnce() -> String,
    ) -> Result<()> {
        self.emit_projected(|| Ok(wire::collected_section(context, report())), human)
    }

    fn emit_projected(
        &mut self,
        project: impl FnOnce() -> Result<serde_json::Value>,
        human: impl FnOnce() -> String,
    ) -> Result<()> {
        if self.format == Format::Json { self.emit(&project()?, human) } else { self.line(&human()) }
    }

    fn emit(&mut self, value: &impl Serialize, human: impl FnOnce() -> String) -> Result<()> {
        if self.format == Format::Json {
            let bytes = bounded_output::json(value, self.limit)?;
            self.writer.write_all(&bytes).map_err(|_| output_failed())
        } else {
            self.line(&human())
        }
    }

    fn line(&mut self, text: &str) -> Result<()> {
        writeln!(self.writer, "{text}").map_err(|_| output_failed())
    }
}
fn output_failed() -> culprit_core::Error {
    culprit_core::Error::internal(t!("cli.output_failed"))
}

#[cfg(test)]
mod tests;
