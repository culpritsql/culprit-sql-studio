//! Archive investigation resolves only query and recovery profiles; source databases and delivery stay out of scope.
use crate::{
    bounded_output,
    output::{Format, Out},
};
use clap::{Args, Subcommand, ValueEnum};
#[cfg(test)]
use culprit_core::NativeRuntimePopulationCatalog;
#[cfg(test)]
use culprit_core::telemetry::SourceObservation;
use culprit_core::{
    Result, t,
    telemetry::{DeliveryProblem, NativeIdentity, valid_digest},
};
use culprit_evidence::analytical::evidence::EvidenceFamily;
use culprit_evidence::analytical::evidence::EvidenceReadBudget;
use culprit_evidence::analytical::evidence::RecoveryPayloadBudget;
use culprit_model::format;
use culprit_read::cancellation::CollectionCancellation;
use culprit_warehouse::evidence::Analysis;
use culprit_workspace::evidence::EvidenceConfig;
use culprit_workspace::evidence::EvidenceRequest;
#[cfg(test)]
use culprit_workspace::evidence::EvidenceRuntime;
use culprit_workspace::evidence::RetainedDefinition;
use culprit_workspace::evidence::{
    EvidenceService,
    capture::{ReadCaptures, ReadPlan, read_captures},
};
use culprit_workspace::presentation::archive::{self, EvidencePresenter};
#[cfg(test)]
use culprit_workspace::presentation::{
    archive::{read_summary, resolve_population},
    native,
};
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
    plan: &ReadPlan,
    captures: ReadCaptures,
    output: &mut EvidenceOutput<'_>,
) -> Result<u8> {
    let mut display = output.for_source(service.roster(), captures.capture.source());
    let complete = archive::present_captures(service, plan, captures, &mut display)?;
    output.finish(complete)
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
    let mut display = output.for_source(roster, metadata.source());
    let complete = archive::present_source_overhead(metadata, roster, &mut display)?;
    output.finish(complete)
}

struct EvidenceOutput<'a> {
    format: Format,
    limit: usize,
    writer: &'a mut dyn Write,
}

/// The archive verifier hashes the saved representation before handing its selected value to this sink.
struct EvidenceDisplay<'a, 'writer> {
    output: &'a mut EvidenceOutput<'writer>,
    roster: &'a culprit_core::Roster,
    engine: culprit_core::EngineId,
}

impl<'writer> EvidenceOutput<'writer> {
    fn for_source<'a>(
        &'a mut self,
        roster: &'a culprit_core::Roster,
        source: &culprit_core::telemetry::CollectionDescription,
    ) -> EvidenceDisplay<'a, 'writer> {
        EvidenceDisplay { output: self, roster, engine: source.target.engine() }
    }
}

impl EvidencePresenter for EvidenceDisplay<'_, '_> {
    fn emit_projected(
        &mut self,
        project: impl FnOnce() -> Result<serde_json::Value>,
        human: impl FnOnce() -> String,
    ) -> Result<()> {
        if self.output.format == Format::Json { self.emit(&project()?, human) } else { self.output.line(&human()) }
    }

    fn emit(&mut self, value: &impl Serialize, human: impl FnOnce() -> String) -> Result<()> {
        if self.output.format == Format::Json {
            let owner = self.roster.require(&self.engine)?;
            let target = culprit_model::AdvicePresentation::redacted_for(owner);
            let bytes = bounded_output::presented_json(value, self.output.limit, target)?;
            self.output.writer.write_all(&bytes).map_err(|_| output_failed())
        } else {
            self.output.line(&human())
        }
    }
}
impl EvidenceOutput<'_> {
    fn finish(&mut self, complete: bool) -> Result<u8> {
        if !complete && self.format == Format::Text {
            self.line(&t!("evidence.cli.read_incomplete"))?;
        }
        Ok(if complete { 0 } else { 2 })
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
