//! One pure host adapter reuses the existing diagnosis pipeline and original-evidence interpreters.
//! Native acquisition, durable scheduling, authentication and publication stay with their existing owners.

use crate::evidence::NativeRange;
use crate::retained_synthesis::RetainedAccess;
use crate::{Finding, ResolvedSnapshot, telemetry::*};
use culprit_model::derived_diagnosis::DerivedContextIssue;
use culprit_model::{ComponentVersion, Engine, error::Error, finding::SubjectKind, locate_error};
use culprit_model::{Result, Roster, UtcInstant, error_detail::DeliveryProblem, ledger::EarlierPages};
use culprit_protocol::{
    blocking::SeenWaits,
    derived_diagnosis::{DerivedChangeEvaluation, DerivedDiagnosisDescription, participants::DerivedWhen},
};

use crate::retained_synthesis::collected_evidence::settings::SettingsProjection;
use culprit_evidence::{
    analytical::ranked_answers::AnalysisRules,
    original_projection::{
        SelectedOriginals,
        catalog::{CatalogSource, selection::CatalogInputs},
        changes::ChangePlan,
        finding::FindingRows,
    },
};
use std::{collections::BTreeSet, sync::Arc};
mod catalog_findings;
mod changes;
mod finding_context;
use finding_context::FindingContext;
pub mod explanations;
#[cfg(test)]
mod finding_rows;
mod operational;
mod settings;
mod statement_counters;
use crate::retained_synthesis::{
    collected_evidence::{self, RetainedCatalogAnalysis, catalogs::CatalogContext},
    report_parts::ReportPartsBuilder,
};
type IncidentReferences<'a> = culprit_evidence::original_projection::references::ReferenceIndex<'a, TelemetryRecord>;
use culprit_protocol::{
    EvaluationSink, IncidentDatabaseSelector, ProjectedEvidence, ProjectedFindings, ReplayOrigin, ReplaySource,
    SynthesisProjection,
};
mod incidents;
pub mod queries;

// Advance this policy when retained interpretation changes, including builds sharing a package version.
// Revision 31 explains a page wait from the poll that recorded it, also when no follow-up could look at it.
// Revision 34 publishes why no check looked for findings in a capture.
// Revision 33 takes the statement of a repeated Query Store failure from the newest capture of its hour that has it.
// Revision 35 puts everybody who took part into one case and decides once what is known about the responsible statement.
// Revision 36 compares complete structural captures and settings measured at both observations.
pub const BUILTIN_RULES_VERSION: &str = concat!(env!("CARGO_PKG_VERSION"), "/retained-diagnosis-36");

/// What is still known of earlier analyses. Only a collector keeps it.
#[derive(Clone, Copy, Default)]
pub struct EarlierAnalyses<'a> {
    /// What was read of the hours before the primary, or `None` where nobody keeps it.
    pub hours: Option<&'a EarlierPages>,
    pub answers: Option<&'a EarlierAnswers>,
    /// The short waits that the polls of the primary's hours saw.
    pub polls: &'a [SeenWaits],
}

/// The last answers about the incidents of the primary. Somebody who repeats an analysis elsewhere gets the same result with
/// the answer that it names as its earlier one.
#[derive(Clone, Debug, Default)]
pub struct EarlierAnswers {
    pub kept: Vec<DerivedIncident>,
    /// The incidents that had one, for which there was no room.
    pub not_kept: Vec<String>,
    /// Those of other incidents of the same database or server, if one of the primary's can need them.
    pub others: Vec<DerivedIncident>,
    /// The revisions of the primary that say nothing new. What a reader has of their incidents is still everything, so
    /// they get no answer.
    pub unchanged: BTreeSet<String>,
}

impl EarlierAnalyses<'_> {
    fn says_nothing_new(&self, revision_id: &str) -> bool {
        self.answers.is_some_and(|answers| answers.unchanged.contains(revision_id))
    }
}

pub struct ChecksSynthesizer {
    pipeline: Arc<culprit_core::analysis::Pipeline>,
    rules_version: String,
}
impl ChecksSynthesizer {
    /// The host retains its installed checks/stages and supplies their explicit versioned rules policy.
    pub fn new(pipeline: Arc<culprit_core::analysis::Pipeline>, rules_version: impl Into<String>) -> Result<Self> {
        let rules_version = rules_version.into();
        if !culprit_model::derived_diagnosis::valid_derived_label(&rules_version) {
            return Err(locate_error!(invalid()));
        }
        Ok(Self { pipeline, rules_version })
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
    /// The rules that this build ships.
    pub fn builtin_rules() -> AnalysisRules {
        AnalysisRules { analyzer: Self::builtin_analyzer(), version: BUILTIN_RULES_VERSION.into() }
    }
    /// The replay service selects the ordered original proofs. Complete the cross-record authority
    /// checks before consulting the roster, running any check or returning a native projection.
    pub fn prepare<'a>(
        &'a self,
        selection: SelectedOriginals<'a, TelemetryRecord>,
        roster: &'a Roster,
        earlier: EarlierAnalyses<'a>,
    ) -> Result<NativeReplay<'a>> {
        let primary = selection.primary();
        let originals = selection.all();
        let revisions = if matches!(primary.source().observation, SourceObservation::Diagnostics(_)) {
            let revisions = super::incident_history::retained(primary)?;
            Some(incidents::Batch::prepare(revisions, &selection, earlier)?)
        } else {
            None
        };
        culprit_evidence::original_projection::admit_originals_in(originals, roster)?;
        let engine = RetainedAccess::resolve(roster, primary.source().target.engine())?;
        let builder = self.pipeline.as_ref();
        let captures = collected_evidence::captures_of(&engine.id());
        let catalog = CatalogInputs::<NativeRange>::replay(&selection, captures.catalog_policy(), roster)?;
        let role = catalog.selection.role();
        let context = captures.read_catalogs(catalog.selection, &engine.id())?;
        let (standalone_catalog, catalogs) = match role {
            culprit_protocol::synthesis_catalog::CatalogRole::Primary => {
                let report = collected_evidence::catalog_findings::analyze_selected(
                    primary,
                    context,
                    earlier.hours,
                    builder,
                    engine,
                )?;
                (Some(Box::new(report)), CatalogContext::default())
            }
            culprit_protocol::synthesis_catalog::CatalogRole::Companion => (None, context),
        };
        let settings = catalog.settings.compare_settings(&engine.id());
        let mut change_issues = settings.issues;
        let history = match catalog.history {
            Some(history) => captures.compare_catalog(history, &engine.id(), &mut change_issues)?,
            None => None,
        };
        let primary_settings = catalog.primary_settings.map(SettingsProjection::prepare).transpose()?.map(Box::new);
        let changes = changes::plan(
            &selection,
            history,
            settings.comparison,
            self.pipeline.policies().non_config_settings_for(engine.owner()),
        )?;
        Ok(NativeReplay {
            selection,
            revisions,
            builder,
            engine,
            standalone_catalog,
            primary_settings,
            catalogs,
            changes,
            change_issues,
            earlier_hours: earlier.hours,
            polls: earlier.polls,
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

    fn server_time(&self) -> Option<(&str, &str)> {
        // The collector reads a server's files without asking the server for the time.
        let is_of_a_file = self.observation.file_feed_range().is_some();
        self.observation.envelope().observation_window().filter(|_| !is_of_a_file)
    }
}

pub struct NativeReplay<'a> {
    selection: SelectedOriginals<'a, TelemetryRecord>,
    revisions: Option<incidents::Batch<'a>>,
    builder: &'a dyn ReportPartsBuilder,
    engine: RetainedAccess<'a>,
    standalone_catalog: Option<Box<RetainedCatalogAnalysis>>,
    primary_settings: Option<Box<SettingsProjection<'a>>>,
    catalogs: CatalogContext,
    changes: ChangePlan<'a, TelemetryRecord, crate::JobExecutionIdentity>,
    change_issues: Vec<DerivedContextIssue>,
    earlier_hours: Option<&'a EarlierPages>,
    polls: &'a [SeenWaits],
}

impl SynthesisProjection for NativeReplay<'_> {
    type Finding = crate::Finding;
    type JobIdentity = crate::JobExecutionIdentity;

    fn context_issues(&self) -> Vec<DerivedContextIssue> {
        let catalogs =
            self.standalone_catalog.as_ref().map_or(self.catalogs.issues(), |catalog| catalog.issues.as_slice());
        let misses_an_incident = super::incident_history::misses_an_incident(self.selection.primary().source());
        catalogs
            .iter()
            .chain(&self.change_issues)
            .copied()
            .chain(self.primary_settings.as_deref().and_then(SettingsProjection::role_limitation))
            .chain(misses_an_incident.then_some(DerivedContextIssue::RefusedIncident))
            .collect()
    }

    fn change_evaluations(&self) -> Result<Vec<DerivedChangeEvaluation>> {
        Ok(self.changes.evaluations())
    }

    fn incidents_seen(&self) -> Option<[UtcInstant; 2]> {
        self.revisions.as_ref()?.seen()
    }

    fn project(
        self,
        description: &DerivedDiagnosisDescription,
        evaluations: &mut dyn EvaluationSink,
    ) -> Result<ProjectedEvidence<Self>> {
        let incidents =
            self.revisions.as_ref().map(|batch| incidents::project(&self, batch, description)).transpose()?;
        let (incidents, refused) = incidents.unzip();
        let Self {
            selection,
            revisions: _,
            builder,
            engine,
            standalone_catalog,
            primary_settings,
            catalogs,
            changes,
            change_issues: _,
            earlier_hours,
            polls,
        } = self;
        let primary = selection.primary();
        let originals = selection.all();
        let database = primary.source().target.database().map(IncidentDatabaseSelector::from_route).transpose()?;
        let rows = FindingRows::new(description, database, engine.owner().spec());
        let mut context = FindingContext {
            pipeline: builder,
            engine,
            rows,
            looked_at: DerivedWhen::measured(&description.observed_from, &description.observed_until)
                .ok_or_else(invalid)?,
            evaluations,
            evaluated: false,
            earlier: earlier_hours,
            hours: Vec::new(),
            read: collected_evidence::own::read_of(primary)?,
            server: collected_evidence::own::server_of(primary.source())?,
            seen: Vec::new(),
        };
        if primary.source().query_history().is_some() {
            queries::findings(&selection, &catalogs, polls, &mut context)?;
        } else if statement_counters::supports(primary) {
            statement_counters::project(primary, originals, &catalogs, &mut context)?;
        } else if operational::supports(primary) {
            operational::findings(&selection, &catalogs, &mut context)?;
        } else if let Some(analysis) = standalone_catalog {
            catalog_findings::project(originals, *analysis, &mut context)?;
        } else if let Some(projection) = primary_settings {
            settings::findings(*projection, &mut context)?;
        }
        let FindingContext { rows, evaluated, hours, .. } = context;
        let findings = if evaluated {
            let mut findings = rows.finish();
            culprit_checks::rank_by(&mut findings, |row| &row.finding);
            ProjectedFindings::Evaluated(findings)
        } else {
            collected_evidence::own::without_findings(primary.source())
        };
        let changes = changes.project(description, engine.owner().grammar())?;
        Ok(ProjectedEvidence { incidents, findings, changes, hours, refused: refused.unwrap_or_default() })
    }
}

fn invalid() -> Error {
    DeliveryProblem::Integrity.error()
}
