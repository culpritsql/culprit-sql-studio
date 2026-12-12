//! One pure host adapter reuses the existing diagnosis pipeline and original-evidence interpreters.
//! Native acquisition, durable scheduling, authentication and publication stay with their existing owners.
use crate::evidence::NativeProjection;
use crate::retained_synthesis::retained_access::RetainedAccess;
use crate::{
    Blocking, BlockingReport, ChangeEvent, CheckAssessment, CheckStatus, ComponentVersion, EngineAccess, EngineId,
    Error, EventKind, EventSource, Finding, IncidentHistoryEvidence, JobExecutionProjection, LocalizedText,
    LockedCheck, MeasurementScope, MemoryParticipantExplanation, MemoryParticipantMechanism, ResolvedEngine,
    ResolvedSnapshot, Setting, SourceOutcome, SubjectKind, locate_error, telemetry::*,
};
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};

use culprit_evidence::original_projection::{OriginalProjection, SelectedOriginals};
use std::sync::Arc;
mod catalog_findings;
mod causal_actors;
mod changes;
pub mod evaluation;
pub mod explanations;
mod finding_rows;
mod job_executions;
mod operational;
mod replication_trends;
mod settings;
mod statement_counters;
use crate::retained_synthesis::{
    collected_evidence::{RetainedCatalogAnalysis, catalogs::CatalogContext, native_operations::NativeMeaning},
    report_parts::ReportPartsBuilder,
};
use culprit_protocol::{
    ProjectedEvidence, ReplayOrigin, ReplaySource, SynthesisProjection, synthesis_output_budget::OutputBudget,
};
mod incident_queries;
pub mod incidents;
pub mod queries;

// Advance this policy when retained interpretation changes, including builds sharing a package version.
pub const BUILTIN_RULES_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "/retained-diagnosis-25");

pub struct ChecksSynthesizer {
    pipeline: Arc<culprit_core::analysis::Pipeline>,
    report_builder: Option<Arc<dyn ReportPartsBuilder>>,
    native_meaning: NativeMeaning,
    rules_version: String,
}
impl ChecksSynthesizer {
    /// The host retains its installed checks/stages and supplies their explicit versioned rules policy.
    pub fn new(pipeline: Arc<culprit_core::analysis::Pipeline>, rules_version: impl Into<String>) -> Result<Self> {
        let rules_version = rules_version.into();
        if !culprit_model::derived_diagnosis::valid_derived_label(&rules_version) {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { pipeline, report_builder: None, native_meaning: Default::default(), rules_version })
    }
    pub fn with_report_builder(mut self, builder: Arc<dyn ReportPartsBuilder>) -> Self {
        self.report_builder = Some(builder);
        self
    }

    pub fn with_native_meaning(mut self, meaning: NativeMeaning) -> Self {
        self.native_meaning = meaning;
        self
    }

    pub fn analyzer(&self) -> ComponentVersion {
        Self::builtin_analyzer()
    }
    pub fn rules_version(&self) -> &str {
        &self.rules_version
    }
    pub fn pipeline(&self) -> &Arc<culprit_core::analysis::Pipeline> {
        &self.pipeline
    }
    pub fn builtin_analyzer() -> ComponentVersion {
        ComponentVersion::package(
            "culprit-checks",
            env!("CARGO_PKG_VERSION"),
            option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
        )
    }
    /// The replay service selects the ordered original proofs. Complete the cross-record authority
    /// checks before consulting the roster, running any check or returning a native projection.
    pub fn prepare<'a>(
        &'a self,
        selection: SelectedOriginals<'a, NativeProjection>,
        roster: &'a Roster,
    ) -> Result<NativeReplay<'a>> {
        let primary = selection.primary();
        let originals = selection.all();
        if matches!(primary.source().observation, SourceObservation::Diagnostics(_)) {
            incidents::validate_contributing_originals(primary, originals)?;
        }
        culprit_evidence::original_projection::admit_originals_in(originals, roster)?;
        let engine = RetainedAccess::resolve(roster, primary.source().target.engine())?;
        let builder = self.report_builder.as_deref().unwrap_or(self.pipeline.as_ref());
        let standalone_catalog = if catalog_findings::supports(primary) {
            Some(Box::new(catalog_findings::analyze(primary, originals, builder, engine)?))
        } else {
            None
        };
        let catalogs = if standalone_catalog.is_some() {
            CatalogContext::default()
        } else {
            CatalogContext::from_originals_with(primary, originals, engine)?
        };
        let changes = changes::ComparisonPlan::select(primary, originals, engine)?;
        let job_executions = job_executions::JobExecutionPlan::select(primary)?;
        let replication = replication_trends::ReplicationComparison::select(originals)?;
        Ok(NativeReplay {
            selection,
            builder,
            native_meaning: &self.native_meaning,
            engine,
            standalone_catalog,
            catalogs,
            changes,
            job_executions,
            replication,
        })
    }
}

/// The only source classification needed to derive portable input provenance.
impl ReplaySource for CollectionDescription {
    fn replay_origin(&self) -> Option<ReplayOrigin<'_>> {
        match &self.observation {
            SourceObservation::DerivedDiagnosis(_) => None,
            SourceObservation::Diagnostics(_) => Some(ReplayOrigin::Revision),
            source => Some(match source.snapshot() {
                Some(snapshot)
                    if matches!(
                        snapshot.dataset,
                        SnapshotDataset::Tables
                            | SnapshotDataset::Indexes
                            | SnapshotDataset::Columns
                            | SnapshotDataset::Statistics
                            | SnapshotDataset::Settings
                            | SnapshotDataset::ForeignKeys
                            | SnapshotDataset::CheckConstraints
                            | SnapshotDataset::Objects
                            | SnapshotDataset::Triggers
                            | SnapshotDataset::Partitions
                    ) =>
                {
                    ReplayOrigin::Catalog { observed_until: &snapshot.observed_until }
                }
                _ => ReplayOrigin::Observation,
            }),
        }
    }
}

pub struct NativeReplay<'a> {
    selection: SelectedOriginals<'a, NativeProjection>,
    builder: &'a dyn ReportPartsBuilder,
    native_meaning: &'a NativeMeaning,
    engine: RetainedAccess<'a>,
    standalone_catalog: Option<Box<RetainedCatalogAnalysis>>,
    catalogs: CatalogContext,
    changes: changes::ComparisonPlan<'a>,
    job_executions: Option<job_executions::JobExecutionPlan<'a>>,
    replication: Option<replication_trends::ReplicationComparison<'a>>,
}

impl SynthesisProjection for NativeReplay<'_> {
    type Reply = DerivedDiagnosis;

    fn context_issues(&self) -> Vec<DerivedContextIssue> {
        let catalogs =
            self.standalone_catalog.as_ref().map_or(self.catalogs.issues(), |catalog| catalog.issues.as_slice());
        catalogs
            .iter()
            .chain(&self.changes.issues)
            .copied()
            .chain(settings::role_limitation(self.selection.primary()))
            .collect()
    }

    fn change_evaluations(&self) -> Result<Vec<DerivedChangeEvaluation>> {
        let mut evaluations = Vec::new();
        evaluations.extend(self.changes.evaluation());
        if let Some(comparison) = &self.replication {
            evaluations.push(comparison.evaluation()?);
        }
        if let Some(plan) = &self.job_executions {
            evaluations.push(plan.evaluation());
        }
        Ok(evaluations)
    }

    fn empty(description: DerivedDiagnosisDescription) -> DerivedDiagnosis {
        DerivedDiagnosis { description, incidents: vec![], findings: vec![], changes: vec![] }
    }

    fn project(self, output: &mut DerivedDiagnosis, budget: &mut OutputBudget) -> Result<ProjectedEvidence> {
        let Self {
            selection,
            builder,
            native_meaning,
            engine,
            standalone_catalog,
            catalogs,
            changes,
            job_executions,
            replication,
        } = self;
        let primary = selection.primary();
        let originals = selection.all();
        let description = &output.description;
        let mut result = ProjectedEvidence::default();
        if matches!(primary.source().observation, SourceObservation::Diagnostics(_)) {
            output.incidents = incidents::project(originals, description, engine, budget)?;
            result.incidents = Some(output.incidents.len());
        }
        if settings::supports(primary) {
            let projected = settings::findings(primary, description, builder, engine, budget)?;
            output.findings = projected.findings;
            result.evaluations = projected.evaluations;
            result.findings = Some(output.findings.len());
        }
        if let Some(catalog_analysis) = standalone_catalog {
            let projected =
                catalog_findings::project(primary, originals, *catalog_analysis, description, engine, budget)?;
            output.findings = projected.findings;
            result.evaluations = projected.evaluations;
            result.findings = Some(output.findings.len());
        }
        let meaning = native_meaning.for_original(primary.source())?;
        if operational::supports(primary) || (meaning.is_some() && primary.source().target.database().is_some()) {
            let projected = operational::findings(primary, description, builder, &catalogs, engine, budget, meaning)?;
            output.findings = projected.findings;
            result.evaluations = projected.evaluations;
            result.findings = Some(output.findings.len());
        }
        if statement_counters::supports(primary) {
            let projected =
                statement_counters::project(primary, originals, description, builder, &catalogs, engine, budget)?;
            output.findings = projected.findings;
            result.evaluations = projected.evaluations;
            if projected.evaluated {
                result.findings = Some(output.findings.len());
            }
        }
        if primary.source().query_history().is_some() {
            let projected = queries::findings(primary, description, builder, &catalogs, engine, budget)?;
            output.findings = projected.findings;
            result.evaluations = projected.evaluations;
            result.findings = Some(output.findings.len());
        }
        output.changes = changes.project_in(description, builder, engine, budget)?;
        if let Some(comparison) = replication {
            output.changes.extend(comparison.project(description, engine, budget)?);
        }
        if let Some(plan) = job_executions {
            output.changes.extend(plan.project(description, engine, budget)?);
        }
        result.changes = output.changes.len();
        Ok(result)
    }

    fn description(output: &mut DerivedDiagnosis) -> &mut DerivedDiagnosisDescription {
        &mut output.description
    }

    fn validate(output: &DerivedDiagnosis) -> Result<()> {
        output.validate()
    }
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}
fn capacity() -> Error {
    DeliveryProblem::Capacity.error()
}
