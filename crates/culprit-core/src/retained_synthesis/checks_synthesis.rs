//! One pure host adapter reuses the existing diagnosis pipeline and original-evidence interpreters.
//! Native acquisition, durable scheduling, authentication and publication stay with their existing owners.

use crate::evidence::{NativeProjection, NativeRange};
use crate::retained_synthesis::retained_access::RetainedAccess;
use crate::{BlockingReport, ChangeEvent, Finding, JobExecutionProjection, ResolvedSnapshot, telemetry::*};
use culprit_model::derived_diagnosis::DerivedContextIssue;
use culprit_model::{
    ComponentVersion, LocalizedText, ResolvedEngine,
    coverage::SourceOutcome,
    engine_access::EngineAccess,
    error::Error,
    events::{EventKind, EventSource},
    finding::SubjectKind,
    locate_error,
};
use culprit_model::{Result, Roster, error_detail::DeliveryProblem};
use culprit_protocol::derived_diagnosis::{DerivedChangeEvaluation, DerivedDiagnosisDescription};
use culprit_protocol::reports::incident_history_report::IncidentHistoryEvidence;

use crate::retained_synthesis::collected_evidence::settings::SettingsProjection;
use culprit_evidence::original_projection::{
    OriginalProjection, SelectedOriginals,
    catalog::{CatalogSource, selection::CatalogInputs},
    finding::FindingRows,
    settings::ComparisonPlan,
};
use std::sync::Arc;
mod catalog_findings;
mod causal_actors;
mod changes;
mod finding_context;
use finding_context::FindingContext;
pub mod explanations;
#[cfg(test)]
mod finding_rows;
mod job_executions;
mod operational;
mod replication_trends;
mod settings;
mod statement_counters;
use crate::retained_synthesis::{
    collected_evidence::{
        self, RetainedCatalogAnalysis,
        catalogs::{CatalogContext, selection::policy},
        native_operations::NativeMeaning,
    },
    report_parts::ReportPartsBuilder,
};
type IncidentReferences<'a> = culprit_evidence::original_projection::references::ReferenceIndex<'a, TelemetryRecord>;
use culprit_protocol::{
    EvaluationSink, IncidentDatabaseSelector, ProjectedEvidence, ReplayOrigin, ReplaySource, SynthesisProjection,
    synthesis_output_budget::OutputBudget,
};
#[cfg(test)]
mod incident_queries;
mod incidents;
pub mod queries;

// Advance this policy when retained interpretation changes, including builds sharing a package version.
pub const BUILTIN_RULES_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "/retained-diagnosis-28");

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
        let revisions = if matches!(primary.source().observation, SourceObservation::Diagnostics(_)) {
            let revisions = super::incident_history::retained(primary)?;
            Some(incidents::Batch::prepare(revisions, originals)?)
        } else {
            None
        };
        culprit_evidence::original_projection::admit_originals_in(originals, roster)?;
        let engine = RetainedAccess::resolve(roster, primary.source().target.engine())?;
        let builder = self.report_builder.as_deref().unwrap_or(self.pipeline.as_ref());
        let catalog = CatalogInputs::<NativeRange>::replay(&selection, policy(engine), roster)?;
        let role = catalog.selection.role();
        let context = CatalogContext::project_selection(catalog.selection, engine)?;
        let (standalone_catalog, catalogs) = match role {
            culprit_protocol::synthesis_catalog::CatalogRole::Primary => {
                let report = collected_evidence::catalog_findings::analyze_selected(primary, context, builder, engine)?;
                (Some(Box::new(report)), CatalogContext::default())
            }
            culprit_protocol::synthesis_catalog::CatalogRole::Companion => (None, context),
        };
        let changes = catalog.changes.compare(&engine.id());
        let primary_settings = catalog.primary_settings.map(SettingsProjection::prepare).transpose()?.map(Box::new);
        let job_executions = job_executions::JobExecutionPlan::select(primary)?;
        let replication = replication_trends::ReplicationComparison::select(originals)?;
        Ok(NativeReplay {
            selection,
            revisions,
            builder,
            native_meaning: &self.native_meaning,
            engine,
            standalone_catalog,
            primary_settings,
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
            _ => Some(match self.catalog_snapshot() {
                Some(snapshot) => ReplayOrigin::Catalog { observed_until: &snapshot.observed_until },
                None => ReplayOrigin::Observation,
            }),
        }
    }
}

pub struct NativeReplay<'a> {
    selection: SelectedOriginals<'a, NativeProjection>,
    revisions: Option<incidents::Batch<'a>>,
    builder: &'a dyn ReportPartsBuilder,
    native_meaning: &'a NativeMeaning,
    engine: RetainedAccess<'a>,
    standalone_catalog: Option<Box<RetainedCatalogAnalysis>>,
    primary_settings: Option<Box<SettingsProjection<'a>>>,
    catalogs: CatalogContext,
    changes: ComparisonPlan<'a, NativeProjection>,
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
            .chain(self.primary_settings.as_deref().and_then(SettingsProjection::role_limitation))
            .collect()
    }

    fn change_evaluations(&self) -> Result<Vec<DerivedChangeEvaluation>> {
        let mut evaluations = Vec::new();
        evaluations.extend(self.changes.comparison.as_ref().map(|settings| settings.evaluation()));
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

    fn project(
        self,
        output: &mut DerivedDiagnosis,
        budget: &mut OutputBudget,
        evaluations: &mut dyn EvaluationSink,
    ) -> Result<ProjectedEvidence> {
        let description = &output.description;
        let mut result = ProjectedEvidence::default();
        if let Some(revisions) = &self.revisions {
            output.incidents = incidents::project(&self, revisions, description, budget)?;
            result.incidents = Some(output.incidents.len());
        }
        let Self {
            selection,
            revisions: _,
            builder,
            native_meaning,
            engine,
            standalone_catalog,
            primary_settings,
            catalogs,
            changes,
            job_executions,
            replication,
        } = self;
        let primary = selection.primary();
        let originals = selection.all();
        let database = primary.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
        let rows = FindingRows::new(description, database, engine.owner().spec(), budget);
        let mut context = FindingContext { pipeline: builder, engine, rows, evaluations, evaluated: false };
        let meaning = native_meaning.for_original(primary.source())?;
        if primary.source().query_history().is_some() {
            queries::findings(&selection, &catalogs, &mut context)?;
        } else if statement_counters::supports(primary) {
            statement_counters::project(primary, originals, &catalogs, &mut context)?;
        } else if operational::supports(primary) || (meaning.is_some() && primary.source().target.database().is_some())
        {
            operational::findings(&selection, &catalogs, meaning, &mut context)?;
        } else if let Some(analysis) = standalone_catalog {
            catalog_findings::project(originals, *analysis, &mut context)?;
        } else if let Some(projection) = primary_settings {
            settings::findings(*projection, &mut context)?;
        }
        if context.evaluated {
            output.findings = context.rows.finish();
            result.findings = Some(output.findings.len());
        }
        output.changes = match changes.comparison {
            Some(settings) => changes::project_in(settings, description, builder, engine, budget)?,
            None => Vec::new(),
        };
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
