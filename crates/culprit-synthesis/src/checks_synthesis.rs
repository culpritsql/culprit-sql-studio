//! One pure host adapter reuses the existing diagnosis pipeline and original-evidence interpreters.
//! Native acquisition, durable scheduling, authentication and publication stay with their existing owners.
use crate::retained_access::RetainedAccess;
use culprit_core::{locate_error, telemetry::*, *};
use culprit_evidence::analytical::evidence::EvidenceCapture;
use culprit_evidence::original_projection::OriginalProjection;
use std::sync::Arc;
mod catalog_findings;
mod causal_actors;
mod changes;
pub mod evaluation;
pub mod explanations;
mod finding_rows;
mod job_executions;
mod operational;
mod output_budget;
mod replication_trends;
mod settings;
mod statement_counters;
use output_budget::OutputBudget;
mod incident_queries;
pub mod incidents;
pub mod queries;

// Advance this policy when retained interpretation changes, including builds sharing a package version.
pub const BUILTIN_RULES_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "/retained-diagnosis-25");

pub struct ChecksSynthesizer {
    pipeline: Arc<culprit_checks::Pipeline>,
    rules_version: String,
}
impl ChecksSynthesizer {
    /// The host retains its installed checks/stages and supplies their explicit versioned rules policy.
    pub fn new(pipeline: Arc<culprit_checks::Pipeline>, rules_version: impl Into<String>) -> Result<Self> {
        let rules_version = rules_version.into();
        if rules_version.is_empty() || rules_version.len() > 1024 || rules_version.chars().any(char::is_control) {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { pipeline, rules_version })
    }
    /// Analyze explicitly selected authenticated warehouse originals through the same retained-input pipeline.
    /// `primary` selects the output family; context keeps its own identity and clocks. This method performs no
    /// warehouse, recovery or source reads: callers retain their existing cumulative read budget and cancellation.
    /// Saved Gold wording is English; `recorded_at`, display metadata and the constructor's rules policy are explicit.
    pub fn synthesize_captures(
        &self,
        primary: &EvidenceCapture,
        context: &[&EvidenceCapture],
        recorded_at: &str,
        display: &DerivedDisplayContext,
    ) -> Result<DerivedDiagnosis> {
        self.synthesize_captures_impl(primary, context, recorded_at, display, None)
    }
    pub fn synthesize_captures_in(
        &self,
        primary: &EvidenceCapture,
        context: &[&EvidenceCapture],
        recorded_at: &str,
        display: &DerivedDisplayContext,
        roster: &Roster,
    ) -> Result<DerivedDiagnosis> {
        self.synthesize_captures_impl(primary, context, recorded_at, display, Some(roster))
    }
    fn synthesize_captures_impl(
        &self,
        primary: &EvidenceCapture,
        context: &[&EvidenceCapture],
        recorded_at: &str,
        display: &DerivedDisplayContext,
        roster: Option<&Roster>,
    ) -> Result<DerivedDiagnosis> {
        if context.len() >= MAX_DERIVED_CAPTURES {
            return Err(capacity());
        }
        let originals = std::iter::once(primary)
            .chain(context.iter().copied())
            .map(EvidenceCapture::verified_original)
            .collect::<Result<Vec<_>>>()?;
        let borrowed = originals.iter().map(|original| original as &dyn OriginalProjection).collect::<Vec<_>>();
        match roster {
            Some(roster) => self.analyze_originals_in(&borrowed, recorded_at, display, vec![], roster),
            None => self.analyze_originals(&borrowed, recorded_at, display, vec![]),
        }
    }
    pub fn analyzer(&self) -> ComponentVersion {
        Self::builtin_analyzer()
    }
    pub fn rules_version(&self) -> &str {
        &self.rules_version
    }
    pub fn pipeline(&self) -> &Arc<culprit_checks::Pipeline> {
        &self.pipeline
    }
    pub fn builtin_analyzer() -> ComponentVersion {
        ComponentVersion::package(
            "culprit-checks",
            env!("CARGO_PKG_VERSION"),
            option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
        )
    }
    pub fn analyze_originals(
        &self,
        originals: &[&dyn OriginalProjection],
        recorded_at: &str,
        display: &DerivedDisplayContext,
        context_issues: Vec<DerivedContextIssue>,
    ) -> Result<DerivedDiagnosis> {
        // One wording owner serves both authenticated intake adapters and restores the caller's locale.
        culprit_core::i18n::scope("en", || {
            self.project_originals(originals, recorded_at, display, context_issues, None)
        })
    }
    pub fn analyze_originals_in(
        &self,
        originals: &[&dyn OriginalProjection],
        recorded_at: &str,
        display: &DerivedDisplayContext,
        context_issues: Vec<DerivedContextIssue>,
        roster: &Roster,
    ) -> Result<DerivedDiagnosis> {
        culprit_core::i18n::scope("en", || {
            self.project_originals(originals, recorded_at, display, context_issues, Some(roster))
        })
    }

    fn project_originals(
        &self,
        originals: &[&dyn OriginalProjection],
        recorded_at: &str,
        display: &DerivedDisplayContext,
        context_issues: Vec<DerivedContextIssue>,
        roster: Option<&Roster>,
    ) -> Result<DerivedDiagnosis> {
        let primary = *originals.first().ok_or_else(|| locate_error!(invalid()))?;
        if !display.is_valid()
            || originals.len() > MAX_DERIVED_CAPTURES
            || originals.iter().enumerate().any(|(position, original)| {
                !original.original().is_valid()
                    || originals[..position].iter().any(|before| before.capture() == original.capture())
            })
            || originals
                .iter()
                .any(|original| matches!(original.source().observation, SourceObservation::DerivedDiagnosis(_)))
        {
            return Err(locate_error!(invalid()));
        }
        let mut description = description(originals, recorded_at, self.analyzer(), &self.rules_version, display)?;
        description.context_issues = context_issues;
        if let Some(roster) = roster {
            if matches!(primary.source().observation, SourceObservation::Diagnostics(_)) {
                incidents::validate_contributing_originals(primary, originals)?;
            }
            let mut owners = culprit_evidence::original_projection::OriginalOwners::default();
            for original in originals {
                owners.include(original.source(), original.records().iter().map(|row| row.row()))?;
            }
            owners.admit(roster)?;
        }
        let engine = RetainedAccess::resolve(roster, primary.source().target.engine())?;
        let standalone_catalog = if catalog_findings::supports(primary) {
            Some(catalog_findings::analyze(primary, originals, &self.pipeline, engine)?)
        } else {
            None
        };
        let catalogs = if standalone_catalog.is_some() {
            crate::collected_evidence::catalogs::CatalogContext::default()
        } else {
            crate::collected_evidence::catalogs::CatalogContext::from_originals_with(primary, originals, engine)?
        };
        let changes = changes::ComparisonPlan::select(primary, originals, engine)?;
        let job_executions = job_executions::JobExecutionPlan::select(primary)?;
        let replication = replication_trends::ReplicationComparison::select(originals)?;
        let catalog_issues = standalone_catalog.as_ref().map_or(catalogs.issues(), |c| c.issues.as_slice());
        for &issue in catalog_issues.iter().chain(&changes.issues) {
            if !description.context_issues.contains(&issue) {
                description.context_issues.push(issue);
            }
        }
        if let Some(issue) = settings::role_limitation(primary)
            && !description.context_issues.contains(&issue)
        {
            description.context_issues.push(issue);
        }
        if let Some(evaluation) = changes.evaluation() {
            description.change_evaluations.push(evaluation);
            description.output_coverage.changes = DerivedOutputCoverage::Evaluated;
        }
        if let Some(comparison) = &replication {
            description.change_evaluations.push(comparison.evaluation()?);
            description.output_coverage.changes = DerivedOutputCoverage::Evaluated;
        }
        if let Some(plan) = &job_executions {
            description.change_evaluations.push(plan.evaluation());
            description.output_coverage.changes = DerivedOutputCoverage::Evaluated;
        }
        description.analysis_id = description.expected_analysis_id()?;
        let mut output =
            DerivedDiagnosis { description: description.clone(), incidents: vec![], findings: vec![], changes: vec![] };
        let mut budget = OutputBudget::new(&output)?;
        if matches!(primary.source().observation, SourceObservation::Diagnostics(_)) {
            output.incidents = incidents::project(originals, &description, engine, &mut budget)?;
            description.output_coverage.incidents = DerivedOutputCoverage::Evaluated;
        }
        if settings::supports(primary) {
            let projected = settings::findings(primary, &description, &self.pipeline, engine, &mut budget)?;
            output.findings = projected.findings;
            description.finding_evaluations = projected.evaluations;
            description.output_coverage.findings = DerivedOutputCoverage::Evaluated;
        }
        if let Some(catalog_analysis) = standalone_catalog {
            let projected =
                catalog_findings::project(primary, originals, catalog_analysis, &description, engine, &mut budget)?;
            output.findings = projected.findings;
            description.finding_evaluations = projected.evaluations;
            description.output_coverage.findings = DerivedOutputCoverage::Evaluated;
        }
        if operational::supports(primary) {
            let projected =
                operational::findings(primary, &description, &self.pipeline, &catalogs, engine, &mut budget)?;
            output.findings = projected.findings;
            description.finding_evaluations = projected.evaluations;
            description.output_coverage.findings = DerivedOutputCoverage::Evaluated;
        }
        if statement_counters::supports(primary) {
            let projected = statement_counters::project(
                primary,
                originals,
                &description,
                &self.pipeline,
                &catalogs,
                engine,
                &mut budget,
            )?;
            output.findings = projected.findings;
            description.finding_evaluations = projected.evaluations;
            if projected.evaluated {
                description.output_coverage.findings = DerivedOutputCoverage::Evaluated;
            }
        }
        if primary.source().query_history().is_some() {
            let projected = queries::findings(primary, &description, &self.pipeline, &catalogs, engine, &mut budget)?;
            output.findings = projected.findings;
            description.finding_evaluations = projected.evaluations;
            description.output_coverage.findings = DerivedOutputCoverage::Evaluated;
        }
        output.changes = match engine.owner() {
            Some(_) => changes.project_in(&description, &self.pipeline, engine, &mut budget)?,
            None => changes.project(&description, &self.pipeline, &mut budget)?,
        };
        if let Some(comparison) = replication {
            output.changes.extend(comparison.project(&description, engine, &mut budget)?);
        }
        if let Some(plan) = job_executions {
            output.changes.extend(plan.project(&description, engine, &mut budget)?);
        }
        description.counts = DerivedDiagnosisCounts {
            incidents: output.incidents.len().try_into().map_err(|_| capacity())?,
            findings: output.findings.len().try_into().map_err(|_| capacity())?,
            changes: output.changes.len().try_into().map_err(|_| capacity())?,
        };
        budget.admit_header_growth(&output.description, &description)?;
        output.description = description;
        output.validate()?;
        Ok(output)
    }
}
fn description(
    originals: &[&dyn OriginalProjection],
    recorded_at: &str,
    analyzer: ComponentVersion,
    rules_version: &str,
    display: &DerivedDisplayContext,
) -> Result<DerivedDiagnosisDescription> {
    let mut from = None;
    let mut until = None;
    let mut inputs = Vec::with_capacity(originals.len());
    for original in originals {
        let start =
            chrono::DateTime::parse_from_rfc3339(original.collected_from()).map_err(|_| locate_error!(invalid()))?;
        let end =
            chrono::DateTime::parse_from_rfc3339(original.collected_until()).map_err(|_| locate_error!(invalid()))?;
        if start > end {
            return Err(locate_error!(invalid()));
        }
        if from.as_ref().is_none_or(|current| start < *current) {
            from = Some(start);
        }
        if until.as_ref().is_none_or(|current| end > *current) {
            until = Some(end);
        }
        let catalog = original
            .source()
            .observation
            .snapshot()
            .filter(|snapshot| {
                matches!(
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
                )
            })
            .map(|snapshot| -> Result<_> {
                Ok(DerivedCatalogProvenance {
                    observed_from: original.collected_from().into(),
                    observed_until: original.collected_until().into(),
                    native_time: Some(DerivedCatalogTime::Utc { at: canonical_time(&snapshot.observed_until)? }),
                })
            })
            .transpose()?;
        let role = if matches!(original.source().observation, SourceObservation::Diagnostics(_)) {
            DerivedInputRole::Revision
        } else if catalog.is_some() {
            DerivedInputRole::Catalog
        } else {
            DerivedInputRole::Observation
        };
        inputs.push(DerivedInputReference { capture: original.original().clone(), role, catalog });
    }
    let unavailable = |reason| DerivedOutputCoverage::ContextUnavailable { reason };
    let mut description = DerivedDiagnosisDescription {
        analysis_id: String::new(),
        analyzer,
        rules_version: rules_version.into(),
        language: "en".into(),
        display: display.clone(),
        recorded_at: canonical_time(recorded_at)?,
        observed_from: canonical_time(&from.ok_or_else(|| locate_error!(invalid()))?.to_rfc3339())?,
        observed_until: canonical_time(&until.ok_or_else(|| locate_error!(invalid()))?.to_rfc3339())?,
        inputs,
        origin: AnalysisOrigin::RetainedInput,
        input_read_complete: originals.iter().all(|original| original.is_read_complete()),
        finding_evaluations: Default::default(),
        change_evaluations: vec![],
        context_issues: vec![],
        counts: DerivedDiagnosisCounts::default(),
        output_coverage: DerivedOutputCoverageSet {
            incidents: unavailable(DerivedOutputGap::NoDiagnosticRevisions),
            findings: unavailable(DerivedOutputGap::AnalysisSourceUnavailable),
            changes: unavailable(DerivedOutputGap::CatalogComparisonUnavailable),
        },
    };
    description.analysis_id = description.expected_analysis_id()?;
    Ok(description)
}
fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}
fn capacity() -> Error {
    DeliveryProblem::Capacity.error()
}
