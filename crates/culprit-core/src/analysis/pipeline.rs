//! How a snapshot becomes a report. Six stages, in this order, each a list you can read top to bottom and extend:
//!
//! 1. **Prepare**: make the snapshot say what the database says now, before anything reads it. Query Store keeps a
//!    plan's first XML, so a plan captured before a column changed type still shows the old conversion; marking it
//!    here keeps every check and every plan insight from reporting a mismatch the table no longer has.
//! 2. **Compose operational sections**: explain operational reports, job schedules and admitted section contributions
//!    from the resolved snapshot (`operational_reports`, `jobs`, `ScanInputs`) before checks run.
//! 3. **Detect**: every check that applies to the engine and can run with what the login sees looks at the admitted
//!    `Scan` for one kind of problem ([`crate::all`]). A check that needs a capability the scan lacks is listed as
//!    locked, with the reason, instead of running on missing data.
//! 4. **Refine**: rules over every check's findings (`refine.rs`). Two findings about one cause become one, and a
//!    finding that rests on statements whose cost is behind them (they stopped running, or ran once) says so and ranks
//!    low. A rule here applies to every check on every engine: a false flag several checks could raise is fixed once.
//! 5. **Rank and summarize**: active findings first, by impact, grade pressure findings, then build the headline.
//! 6. **Annotate plans**: attach admitted plan advice to the snapshot's plans and finalize check assessments.
//!
//! Before all of this, a provider's sources (Query Store, pg_stat_statements, the index usage views…) fill the snapshot,
//! and nothing after it touches a connection. An embedding application adds its own checks, preparation steps or
//! rules with [`Pipeline::with_check_in`], [`Pipeline::with_prepare`] and [`Pipeline::with_refine`]; they run, rank
//! and summarize exactly like the built-in ones.

use std::sync::Arc;

use super::{
    RegisteredCheck,
    portable::{ScanInputs, with_prepared_scan},
};
use crate::{Check, Finding, Report, SnapshotDraft as Snapshot};
use culprit_check_kit::{Contributions, engine_policy::AnalysisPolicies};
use culprit_checks::pipeline::{
    Detection, MeasurementDecision, detect, evaluate_measurement_context, finalize_and_rank_findings,
    finalize_check_assessments, invalidate_inflated_lock_waits, prepare_index_state,
};
use culprit_checks::refine::{BUILTIN_POLICIES, refine_all};
use culprit_model::{Roster, engine_access::EngineAccess, t};

mod connection_outcomes;
mod jobs;
mod maintenance_progress;
#[cfg(test)]
pub(crate) mod mssql;
mod operational_reports;
use culprit_protocol::derived_diagnosis::responsibility::Responsibility;
pub use operational_reports::shared_sections;
mod replication;
mod runtime_populations;
mod statement_work;
mod wait_counters;

/// The same admitted owner, plan roster and policy selection apply throughout each run.
/// Preparation can borrow a resolved view without making an independent policy choice.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct PrepareContext<'a> {
    pub engine: EngineAccess,
    pub roster: &'a Roster,
    pub policies: &'a AnalysisPolicies,
}

impl<'a> PrepareContext<'a> {
    pub fn resolve(self, snapshot: &'a Snapshot) -> culprit_model::error::Result<crate::ResolvedSnapshot<'a>> {
        Ok(crate::ResolvedSnapshot::open(snapshot, self.roster, self.engine.resolved())?.with_policies(self.policies))
    }
}

/// A step that corrects the snapshot before any check reads it. It changes what the data says only where the data
/// contradicts itself or the database (a plan older than the table it describes), never to hide a problem.
pub trait Prepare: Send + Sync {
    /// What it corrects, in a few words.
    fn name(&self) -> &str;
    fn prepare_in_roster(
        &self,
        snapshot: &mut Snapshot,
        context: PrepareContext<'_>,
    ) -> culprit_model::error::Result<()>;
    fn version(&self) -> Option<&str> {
        None
    }
}

/// A rule over all the findings, after every check ran: merge two findings about one cause, or say that a finding
/// rests on statements that are history.
pub trait Refine: Send + Sync {
    /// What it fixes, in a few words.
    fn name(&self) -> &str;
    fn version(&self) -> Option<&str> {
        None
    }

    /// Apply the rule to an admitted snapshot and expose its decisions.
    fn refine_traced_in(
        &self,
        snapshot: &Snapshot,
        findings: &mut Vec<Finding>,
        engine: culprit_model::engine_access::EngineAccess,
        engines: culprit_model::CheckEngines<'_>,
    ) -> Vec<culprit_model::refinement::RefinementDecision>;
}

/// A built-in preparation step: a name and a function.
struct Step {
    name: &'static str,
    run: fn(&mut Snapshot, PrepareContext<'_>),
}

impl Prepare for Step {
    fn name(&self) -> &str {
        self.name
    }

    fn prepare_in_roster(
        &self,
        snapshot: &mut Snapshot,
        context: PrepareContext<'_>,
    ) -> culprit_model::error::Result<()> {
        (self.run)(snapshot, context);
        Ok(())
    }
}

struct PlanCatalogStep;

impl Prepare for PlanCatalogStep {
    fn name(&self) -> &str {
        "plans checked against captured column types and indexes"
    }

    fn prepare_in_roster(
        &self,
        snapshot: &mut Snapshot,
        context: PrepareContext<'_>,
    ) -> culprit_model::error::Result<()> {
        let plans = crate::analysis::plan_catalog::mark_snapshot_in(context.resolve(snapshot)?)?;
        if let Some(workload) = &mut snapshot.workload {
            for (query, plan) in workload.queries.iter_mut().zip(plans) {
                query.plan = plan;
            }
        }
        Ok(())
    }
}

/// The built-in preparation steps, in the order they run.
fn preparation() -> Vec<Arc<dyn Prepare>> {
    let step = |name: &'static str, run: fn(&mut Snapshot, PrepareContext<'_>)| {
        Arc::new(Step { name, run }) as Arc<dyn Prepare>
    };
    vec![
        step("retained observations are worded for this reader", |snapshot, _| {
            snapshot.render_recorded_messages();
        }),
        step("measurement context identifies this database and its clock", |snapshot, _| measurement_context(snapshot)),
        step("observed runtime groups do not establish complete membership", |snapshot, _| {
            runtime_populations::qualify(snapshot)
        }),
        step("statement trends name the buckets that don't account for them", |snapshot, _| {
            if let Some(workload) = &mut snapshot.workload {
                workload.mark_unknown_trend_buckets();
            }
        }),
        step("index availability and maintenance follow the engine", |s, context| {
            let profile = context.engine.profile();
            for index in &mut s.indexes {
                let index = &mut index.base;
                prepare_index_state(index.is_disabled, &mut index.state, &mut index.maintained, profile, &s.server);
            }
        }),
        step("CTE writes named for their base table", |snapshot, context| {
            if let Some(workload) = &mut snapshot.workload {
                culprit_model::sql::resolve_write_targets_for_grammar(&mut workload.queries, context.engine.grammar());
            }
        }),
        Arc::new(PlanCatalogStep),
        step("health counters graded only on the evidence", |snapshot, context| {
            crate::analysis::pressure::grade_on_evidence_in(snapshot, context.engine)
        }),
        step("lock time marked unknown when it covers the entire execution", lock_time_that_counts_the_run),
        step("a scan's filter judged by what its runs measured", |snapshot, context| {
            crate::analysis::indexes::mark_measured_kept(snapshot, context.engine)
        }),
    ]
}

/// A workload is graded on its own period fields; this checks what they add up to. One that doesn't isolate this
/// database, or that names another, is left unassessed; a length nobody can stand behind (bounds the wrong way round, or
/// a window whose bounds and length disagree) is unknown, not a rate's denominator.
fn measurement_context(snapshot: &mut Snapshot) {
    match evaluate_measurement_context(snapshot.identified_measurement(), snapshot.identity_names_this_database()) {
        MeasurementDecision::Unchanged => {}
        MeasurementDecision::DropWorkload(note) => {
            snapshot.workload = None;
            snapshot.notes.push(note);
        }
        MeasurementDecision::SetWindowHours(hours) => {
            if let Some(workload) = &mut snapshot.workload {
                workload.window_hours = hours;
            }
        }
    }
}

fn lock_time_that_counts_the_run(snapshot: &mut Snapshot, context: PrepareContext<'_>) {
    let Ok(owner) = culprit_model::ResolvedServer::open(&snapshot.server, context.engine.resolved()) else { return };
    let policy = context.policies.statements_for(owner.engine());
    if let Some(timing) = (policy.inflated_lock_time)(owner, &snapshot.settings) {
        invalidate_inflated_lock_waits(
            snapshot.workload.as_mut(),
            &mut snapshot.waits,
            &mut snapshot.notes,
            &timing,
            |w| w.category.as_str(),
        );
    }
}

/// The stages and what runs in each.
#[derive(Clone)]
pub struct Pipeline {
    prepare: Vec<Arc<dyn Prepare>>,
    checks: Vec<RegisteredCheck>,
    refine_extensions: Vec<Arc<dyn Refine>>,
    extensions: Vec<culprit_model::analysis_provenance::AnalysisExtension>,
    policies: Option<Arc<culprit_check_kit::engine_policy::AnalysisPolicies>>,
}

impl Pipeline {
    /// Culprit's own steps, checks and rules.
    pub fn builtin() -> Self {
        Pipeline {
            prepare: preparation(),
            checks: crate::analysis::all(),
            refine_extensions: Vec::new(),
            extensions: Vec::new(),
            policies: None,
        }
    }

    /// Supply a custom open policy registry for this pipeline run without mutating global built-in policies.
    pub fn with_policies(mut self, policies: Arc<culprit_check_kit::engine_policy::AnalysisPolicies>) -> Self {
        self.policies = Some(policies);
        self
    }

    pub(crate) fn policies(&self) -> &culprit_check_kit::engine_policy::AnalysisPolicies {
        match self.policies.as_deref() {
            Some(policies) => policies,
            None => crate::engines::builtin_analysis_policies(),
        }
    }

    #[cfg(test)]
    pub(crate) fn without_checks(mut self) -> Self {
        self.checks.clear();
        self
    }

    pub fn with_check_in(mut self, check: Arc<dyn Check>, engines: culprit_model::CheckEngines<'_>) -> Self {
        let id = check.info_in(engines).id;
        if !self.checks.iter().any(|c| c.id() == &id) {
            self.extensions.push(culprit_model::analysis_provenance::AnalysisExtension {
                stage: culprit_model::analysis_provenance::AnalysisStage::Check,
                id: id.as_str().to_owned(),
                version: check.version().map(str::to_string),
            });
            self.checks.push(RegisteredCheck::extension(id, check));
        }
        self
    }

    /// Adds a preparation step after the built-in ones.
    pub fn with_prepare(mut self, step: Arc<dyn Prepare>) -> Self {
        self.extensions.push(culprit_model::analysis_provenance::AnalysisExtension {
            stage: culprit_model::analysis_provenance::AnalysisStage::Prepare,
            id: step.name().into(),
            version: step.version().map(str::to_string),
        });
        self.prepare.push(step);
        self
    }

    /// Adds a rule after the built-in ones, before ranking.
    pub fn with_refine(mut self, rule: Arc<dyn Refine>) -> Self {
        self.extensions.push(culprit_model::analysis_provenance::AnalysisExtension {
            stage: culprit_model::analysis_provenance::AnalysisStage::Refine,
            id: rule.name().into(),
            version: rule.version().map(str::to_string),
        });
        self.refine_extensions.push(rule);
        self
    }

    /// Every check, in run order.
    pub fn checks(&self) -> &[RegisteredCheck] {
        &self.checks
    }

    /// What the check of a finding declared about who or what can be responsible. An error if nobody registered it.
    pub(crate) fn responsible(&self, check: &culprit_model::CheckId) -> culprit_model::Result<Responsibility> {
        let registered = self.checks.iter().find(|registered| registered.id() == check);
        let refused = || culprit_model::locate_error!(culprit_model::EngineRefusal::InvalidSource.into());
        registered.map(RegisteredCheck::responsible).ok_or_else(refused)
    }

    pub fn run_admitted(
        &self,
        snapshot: Snapshot,
        roster: &culprit_model::Roster,
        engine: culprit_model::Engine,
    ) -> culprit_model::error::Result<Report> {
        let mut report = self.run_with_contributions(snapshot, roster, engine, &Contributions::default())?;
        super::cases::answer(&mut report, self, engine.grammar());
        Ok(report)
    }

    /// Run checks over the admitted snapshot and contributions from its original acquisition. Its caller has the rows that
    /// answer who is responsible.
    pub fn run_with_contributions(
        &self,
        snapshot: Snapshot,
        roster: &culprit_model::Roster,
        engine: culprit_model::Engine,
        contributions: &Contributions,
    ) -> culprit_model::error::Result<Report> {
        let engine = crate::ResolvedSnapshot::open(&snapshot, roster, engine)?.engine();
        self.run_in(
            snapshot,
            culprit_model::engine_access::EngineAccess::admitted(engine),
            culprit_model::CheckEngines::Admitted(roster),
            contributions,
        )
    }

    pub(crate) fn analyze_admitted(
        snapshot: Snapshot,
        extra: &[Arc<dyn Check>],
        roster: &culprit_model::Roster,
        engine: culprit_model::Engine,
    ) -> culprit_model::error::Result<Report> {
        let engine = crate::ResolvedSnapshot::open(&snapshot, roster, engine)?.engine();
        let engines = culprit_model::CheckEngines::Admitted(roster);
        let pipeline =
            extra.iter().fold(Self::builtin(), |pipeline, check| pipeline.with_check_in(check.clone(), engines));
        let access = culprit_model::engine_access::EngineAccess::admitted(engine);
        let mut report = pipeline.run_in(snapshot, access, engines, &Contributions::default())?;
        super::cases::answer(&mut report, &pipeline, engine.grammar());
        Ok(report)
    }

    fn detect(
        &self,
        inputs: &ScanInputs<'_>,
        supplied: &Contributions,
        jobs_report: Option<crate::JobsReport>,
        sections: &mut crate::SectionSet,
    ) -> culprit_model::Result<(Detection<Finding>, Vec<culprit_model::refinement::RefinementDecision>)> {
        let source = inputs.source;
        let snapshot = source.wire();
        let roster = source.roster();
        let engines = culprit_model::CheckEngines::Admitted(roster);
        let mut contributions = inputs.contributions(supplied.clone())?;
        crate::analysis::jobs::bind_contribution(source, jobs_report.as_ref(), &mut contributions)?;
        let scan = inputs.scan(&contributions)?;
        if scan.dashboard_signals().is_some() {
            return Err(culprit_model::error_detail::DeliveryProblem::UnsupportedSchema.error());
        }
        operational_reports::add_jobs(sections, snapshot, jobs_report, scan.jobs().cloned())?;
        for section in scan.sections() {
            sections.contribute(section.clone())?;
        }
        let checks = super::checks::context::CheckContext::new(source, &scan)?;
        let judging: Vec<_> = self.checks.iter().filter(|check| check.is_for(&scan)).collect();
        let mut detection = detect(
            &judging,
            &snapshot.server,
            roster,
            |check| check.admitted_info_in(engines, source.policies()),
            |check| check.evidence_in(snapshot, source.access(), &contributions),
            |check| Ok(checks.with_the_rest(check.run_prepared(&checks)?)),
        )?;
        let refinement =
            crate::analysis::refine::with_context(&checks, |cx| refine_all(cx, &mut detection.findings, roster))?;
        Ok((detection, refinement))
    }

    fn run_in(
        &self,
        mut snapshot: Snapshot,
        mut engine: culprit_model::engine_access::EngineAccess,
        engines: culprit_model::CheckEngines<'_>,
        supplied: &Contributions,
    ) -> culprit_model::error::Result<Report> {
        let roster = engines.roster();
        let evidence =
            crate::ReportEvidence { input: Box::new(snapshot.clone()), collected: None, recorded_changes: Vec::new() };
        let mut provenance = culprit_model::analysis_provenance::AnalysisProvenance {
            analyzer: culprit_model::ComponentVersion::package(
                "culprit-checks",
                env!("CARGO_PKG_VERSION"),
                option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
            ),
            pipeline: culprit_model::analysis_provenance::PipelineProvenance {
                prepare: self.prepare.iter().map(|s| s.name().into()).collect(),
                checks: Vec::new(),
                refine: BUILTIN_POLICIES
                    .iter()
                    .map(|policy| policy.label().to_owned())
                    .chain(self.refine_extensions.iter().map(|rule| rule.name().to_owned()))
                    .collect(),
            },
            extensions: self.extensions.clone(),
            origin: culprit_model::analysis_provenance::AnalysisOrigin::Snapshot,
            collection: None,
            previous_analyzer: None,
            baselines: snapshot.baseline_references_for(engine.id()),
        };
        let context = PrepareContext { engine, roster, policies: self.policies() };
        for step in &self.prepare {
            step.prepare_in_roster(&mut snapshot, context)?;
            engine.after_prepare(snapshot.server.engine.clone())?;
            roster.admit_value(&snapshot)?;
        }
        let mut sections = operational_reports::explain(&mut snapshot, engine)?;
        let jobs_report = jobs::explain(&mut snapshot, engine, roster)?;
        // A prepare step may correct evidence, but it cannot transfer supplied evidence to a different acquisition.
        if supplied != &Contributions::default()
            && (snapshot.id != evidence.input.id
                || snapshot.taken_at != evidence.input.taken_at
                || snapshot.identity != evidence.input.identity
                || snapshot.server.database != evidence.input.server.database)
        {
            return Err(culprit_model::EngineRefusal::InvalidSource.into());
        }
        let (mut snapshot, (detection, mut refinement)) =
            with_prepared_scan(snapshot, context, |inputs| self.detect(inputs, supplied, jobs_report, &mut sections))?;
        let Detection { registered_checks, mut findings, locked, mut assessments } = detection;
        provenance.pipeline.checks = registered_checks;
        for rule in &self.refine_extensions {
            let decisions = rule.refine_traced_in(&snapshot, &mut findings, engine, engines);
            roster.admit_value(&(&findings, &decisions))?;
            refinement.extend(decisions);
        }
        let workload = snapshot.workload.as_ref();
        let by_first_scan = |last: &str| {
            workload.is_some_and(|workload| culprit_check_kit::evidence::last_ran_by_first_scan(workload, last))
        };
        finalize_and_rank_findings(&mut findings, |f| &mut f.base, |f| &f.base, by_first_scan);
        crate::analysis::pressure::grade_findings(&mut snapshot, &findings, engine);
        let summary = crate::analysis::summary::summarize_in(&snapshot, &findings, engine);
        crate::analysis::plan_advice::annotate_admitted_plans_with_policies(
            &mut snapshot,
            engine,
            engines.plans(),
            self.policies(),
        )?;
        finalize_check_assessments(&mut assessments, &findings, |f| &f.base);
        // Callback output has already been checked. Validate the derived operational projection independently.
        roster.admit_value(&sections)?;
        let report = Report {
            sections,
            snapshot,
            findings,
            locked,
            summary,
            assessments,
            refinement,
            provenance,
            evidence: Some(evidence),
        };
        if !supplied.sections.is_empty() {
            roster.admit_value(&report)?;
        }
        Ok(report)
    }
}

fn explained_native_failures(snapshot: &mut Snapshot) -> Option<crate::RetainedFailureReport> {
    let captured = snapshot.native_failures_fact().ok()??;
    let source_id = crate::analysis::views::native_failures::primary_source(captured)?.to_string();
    let source = snapshot.sources.iter().find(|source| *source.source == *source_id);
    let result = crate::analysis::native_failures::explain(captured, source);
    if result.is_err() && captured.engine() != snapshot.server.engine.clone() {
        return None;
    }
    admit_explanation(snapshot, source_id, culprit_model::message!("view.native_failures.invalid_capture"), result)
}

pub(crate) fn admit_explanation<R>(
    snapshot: &mut Snapshot,
    source_id: String,
    message: culprit_model::i18n::Message,
    explained: culprit_model::error::Result<R>,
) -> Option<R> {
    match explained {
        Ok(report) => Some(report),
        Err(_) => {
            snapshot.record_unavailable_evidence(&source_id, message);
            None
        }
    }
}

#[cfg(test)]
mod check_contributions_tests;
#[cfg(test)]
mod cleanup_tests;
#[cfg(test)]
mod owner_output_tests;

#[cfg(test)]
mod tests {
    use super::{Arc, Pipeline, Prepare, PrepareContext, Snapshot, preparation, t};
    use crate::{Report, WaitStat};
    use culprit_model::Capability;
    use culprit_model::Counter;

    fn compilation_snapshot() -> Snapshot {
        use crate::telemetry::*;
        use culprit_model::{
            coverage::{SourceOutcome, SourceState},
            identity::NativeQueryIdentity,
            plan::{DefinitionPayload, PayloadUnavailable},
            resources::CompilationMemory,
            time::ResetMarker,
            workload::StatementOrigin,
        };
        use culprit_mssql::query_store::compilation::MssqlQueryCompilation;
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let source = culprit_mssql::read_sources::query_store::QUERY_COMPILATION.id;
        let native = MssqlQueryCompilation {
            query_ids: culprit_protocol::QueryIdGeneration::InTarget,
            statement: DefinitionPayload::Unavailable { reason: PayloadUnavailable::NotCollected },
            origin: StatementOrigin::Unknown,
            identity: NativeQueryIdentity {
                query_id: "42".into(),
                qualifiers: [
                    ("context_settings_id".into(), "5".into()),
                    ("object_id".into(), "1999".into()),
                    ("query_hash".into(), "0123456789ABCDEF".into()),
                    ("initial_compile_at".into(), "2020-01-01T06:00:00.1533333Z".into()),
                ]
                .into(),
            },
            compilations: Counter::new(9_007_199_254_740_993),
            last_compile_at: "2020-01-01T11:59:00.1533333Z".into(),
            average_duration_us: 1500.5,
            timings: Default::default(),
            memory: Some(CompilationMemory { average_kb: Some(2048.5), last_kb: Some(0.0), maximum_kb: Some(16384.0) }),
            seconds_since_first_compile: 21600,
            reset: ResetMarker::Unknown,
        };
        culprit_mssql::facts::scan::set_query_compilation(
            &mut snapshot,
            Some(CompilationSnapshot {
                context: None,
                source: source.into(),
                observed_from: "2026-11-13T10:00:00Z".into(),
                observed_until: "2026-11-13T10:00:01Z".into(),
                observations: vec![crate::Observation::sample(
                    source,
                    native.key().unwrap(),
                    crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlQueryCompilation(Box::new(native)),
                    )),
                )],
            }),
        )
        .unwrap();
        snapshot.sources.push(SourceOutcome {
            source: culprit_model::SourceId::parse(source).unwrap(),
            state: SourceState::Collected,
            reason: Some(culprit_model::LocalizedText::engine("independently retained database compilation totals")),
        });
        snapshot
    }

    #[test]
    fn compilation_replay_uses_the_same_pure_report_and_keeps_native_lifetimes_outside_read_bounds() {
        use culprit_model::time::ObservationBounds;
        let snapshot = compilation_snapshot();
        let native = culprit_mssql::facts::scan::query_compilation(&snapshot).unwrap();
        let source = snapshot.sources.iter().find(|source| *source.source == *native.source).unwrap();
        assert!(native.is_valid());
        let point = ObservationBounds::new(&native.observed_from, &native.observed_until).unwrap();
        let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
            crate::facts::MssqlFact::MssqlQueryCompilation(compilation),
        )) = &native.observations[0].body
        else {
            panic!()
        };
        assert!(!point.contains(&compilation.first_compile_at().unwrap()));
        assert!(!point.contains(&compilation.last_compile_at));
        let rows = native.observations.iter().collect::<Vec<_>>();
        let expected =
            culprit_mssql::query_store::compilation::report::evidence::BoundCompilation::without_definitions(
                native.context.as_ref(),
                rows.iter().copied(),
                Some(source),
            )
            .unwrap()
            .qualify(crate::analysis::test_access(&culprit_portable_roster::engine_ids::MSSQL))
            .unwrap()
            .explain(None)
            .unwrap();
        let original = native.clone();
        let report = {
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert_eq!(
            serde_json::to_value(crate::test_support::query_compilation(&report.sections).unwrap()).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        assert_eq!(culprit_mssql::facts::scan::query_compilation(&report.snapshot), Some(&original));
        let entry = &crate::test_support::query_compilation(&report.sections).unwrap().entries[0];
        assert!(
            entry.metrics.iter().any(|metric| metric.is("view.compilation.metric.count")
                && metric.text.as_deref() == Some("9007199254740993"))
        );
        assert!(entry.metrics.iter().any(|metric| metric.is("common.metric.compile_memory_last") && metric.text.as_deref() == Some("0 KiB")));
    }

    #[test]
    fn a_report_carries_which_trend_buckets_account_for_a_statement() {
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let timeline = snapshot.workload.as_mut().unwrap().timeline.as_mut().unwrap();
        let mut unknown = vec![false; timeline.len()];
        unknown[0] = true;
        timeline.unknown = Some(unknown);
        let roster = culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let report = crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap();
        let trends: Vec<_> = report.snapshot.queries().iter().filter_map(|query| query.trend.as_ref()).collect();
        assert!(!trends.is_empty());
        assert!(trends.iter().all(|trend| trend.unknown.as_ref().is_some_and(|unknown| unknown[0])));
    }

    #[test]
    fn a_validated_empty_compilation_point_does_not_rewrite_collected_global_totals() {
        use culprit_model::coverage::SourceState;
        let mut snapshot = compilation_snapshot();
        culprit_mssql::facts::scan::query_compilation_mut(&mut snapshot).unwrap().observations.clear();
        let native = culprit_mssql::facts::scan::query_compilation(&snapshot).cloned().unwrap();
        let original_source = snapshot.sources.iter().find(|source| *source.source == *native.source).cloned().unwrap();
        let report = {
            let snapshot = snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let explanation = crate::test_support::query_compilation(&report.sections).unwrap();
        assert_eq!(explanation.source_state, Some(SourceState::Empty));
        assert!(explanation.entries.is_empty());
        assert_eq!(explanation.source_reason.as_deref(), original_source.reason_text());
        assert_eq!(
            report.snapshot.sources.iter().find(|source| *source.source == *native.source),
            Some(&original_source)
        );
        assert_eq!(culprit_mssql::facts::scan::query_compilation(&report.snapshot), Some(&native));
    }

    #[test]
    fn partial_unavailable_and_unknown_compilation_visibility_are_not_upgraded_by_replay() {
        use culprit_model::coverage::SourceState;
        for (state, empty) in [
            (Some(SourceState::Partial), false),
            (Some(SourceState::Partial), true),
            (Some(SourceState::Unavailable), true),
            (None, false),
        ] {
            let mut snapshot = compilation_snapshot();
            let native = culprit_mssql::facts::scan::query_compilation_mut(&mut snapshot).unwrap();
            if empty {
                native.observations.clear();
            }
            let source_name = native.source.clone();
            if let Some(state) = state {
                snapshot.sources.iter_mut().find(|source| *source.source == *source_name).unwrap().state = state;
            } else {
                snapshot.sources.retain(|source| *source.source != *source_name);
            }
            let original = culprit_mssql::facts::scan::query_compilation(&snapshot).cloned();
            let report = {
                let snapshot = snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            };
            let explanation = crate::test_support::query_compilation(&report.sections).unwrap();
            assert_eq!(explanation.source_state, state);
            assert_eq!(explanation.entries.is_empty(), empty);
            assert_eq!(
                report.snapshot.sources.iter().find(|source| *source.source == *source_name).map(|source| source.state),
                state
            );
            assert_eq!(culprit_mssql::facts::scan::query_compilation(&report.snapshot), original.as_ref());
        }
    }

    #[test]
    fn admitted_prepare_checks_the_root_and_new_evidence_before_the_next_step() {
        use culprit_model::{EngineId, ErrorCode};
        use std::sync::atomic::{AtomicBool, Ordering};

        struct SetPlanOwner {
            plan_owner: EngineId,
            replace_root: bool,
        }

        impl Prepare for SetPlanOwner {
            fn name(&self) -> &str {
                "set plan owner"
            }

            fn prepare_in_roster(
                &self,
                snapshot: &mut Snapshot,
                _: crate::analysis::PrepareContext<'_>,
            ) -> culprit_model::error::Result<()> {
                if self.replace_root {
                    snapshot.server.engine = culprit_portable_roster::engine_ids::POSTGRES;
                }
                crate::analysis::plan_fixture::edit(
                    snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap(),
                    |plan| plan.engine = self.plan_owner.clone(),
                );
                Ok(())
            }
        }

        struct Observe(Arc<AtomicBool>);

        impl Prepare for Observe {
            fn name(&self) -> &str {
                "observe prepared snapshot"
            }

            fn prepare_in_roster(
                &self,
                _: &mut Snapshot,
                _: crate::analysis::PrepareContext<'_>,
            ) -> culprit_model::error::Result<()> {
                self.0.store(true, Ordering::Relaxed);
                Ok(())
            }
        }

        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[culprit_portable_roster::engine_ids::SQLITE]).unwrap();
        let owner = roster.require(&culprit_portable_roster::engine_ids::SQLITE).unwrap();
        for (plan_owner, replace_root) in [
            (culprit_portable_roster::engine_ids::MYSQL, false),
            (culprit_portable_roster::engine_ids::MYSQL, true),
            (culprit_portable_roster::engine_ids::SQLITE, false),
        ] {
            let ran = Arc::new(AtomicBool::new(false));
            let mut pipeline = Pipeline::builtin().without_checks();
            pipeline.prepare.clear();
            let pipeline = pipeline
                .with_prepare(Arc::new(SetPlanOwner { plan_owner: plan_owner.clone(), replace_root }))
                .with_prepare(Arc::new(Observe(ran.clone())));
            let result = pipeline.run_admitted(snapshot.clone(), &roster, owner);
            if plan_owner == culprit_portable_roster::engine_ids::SQLITE {
                assert!(result.is_ok());
                assert!(ran.load(Ordering::Relaxed));
            } else {
                let error = result.unwrap_err();
                assert_eq!(error.code, ErrorCode::InvalidInput);
                assert_eq!(error.hint.as_deref(), if replace_root { None } else { Some("mysql") });
                assert!(!ran.load(Ordering::Relaxed));
            }
        }
    }

    #[test]
    fn invalid_compilation_clocks_duplicate_keys_and_foreign_native_keys_withhold_only_the_explanation() {
        use culprit_model::{coverage::SourceState, plan::digest};

        for defect in ["clock", "duplicate", "native-key"] {
            let mut snapshot = compilation_snapshot();
            let native = culprit_mssql::facts::scan::query_compilation_mut(&mut snapshot).unwrap();
            match defect {
                "clock" => native.observed_until = "2026-11-13T09:59:59Z".into(),
                "duplicate" => {
                    let mut repeated = native.observations[0].clone();
                    let crate::ObservationBody::Engine(crate::facts::EngineFact::Mssql(
                        crate::facts::MssqlFact::MssqlQueryCompilation(compilation),
                    )) = &mut repeated.body
                    else {
                        panic!()
                    };
                    compilation.compilations = Counter::new(9_007_199_254_740_994);
                    assert!(repeated.is_valid());
                    native.observations.push(repeated);
                }
                "native-key" => native.observations[0].key = digest(b"different native compilation identity"),
                _ => unreachable!(),
            }
            let original = native.clone();
            let report = {
                let snapshot = snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            };
            assert!(crate::test_support::query_compilation(&report.sections).is_none(), "{defect}");
            assert_eq!(culprit_mssql::facts::scan::query_compilation(&report.snapshot), Some(&original), "{defect}");
            let failed = report.snapshot.sources.iter().find(|source| *source.source == *original.source).unwrap();
            assert_eq!(failed.state, SourceState::Unavailable);
            assert_eq!(failed.reason_text(), Some(t!("view.compilation.invalid").as_str()));
            assert!(report.snapshot.notes.iter().any(|note| note.collector == original.source));
        }
    }

    #[test]
    fn task_space_replay_keeps_empty_custom_source_coverage_and_withholds_invalid_clocks() {
        use crate::telemetry::TaskSpaceSnapshot;
        use culprit_model::coverage::{SourceOutcome, SourceState};
        use culprit_mssql::own_reports::MssqlReport;
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let source = "embedded.task-observations";
        let capture = TaskSpaceSnapshot {
            source: source.into(),
            observed_from: "2026-11-13T10:00:00Z".into(),
            observed_until: "2026-11-13T10:00:01Z".into(),
            observations: Vec::new(),
        };
        culprit_mssql::facts::scan::set_task_space(&mut snapshot, Some(capture.clone())).unwrap();
        snapshot.sources.push(SourceOutcome {
            source: culprit_model::SourceId::parse(source).unwrap(),
            state: SourceState::Empty,
            reason: Some(culprit_model::LocalizedText::engine("native task read was empty")),
        });
        let report = {
            let snapshot = snapshot.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let [crate::EngineReport::Mssql(MssqlReport::TaskSpace(explanation))] =
            report.sections.engine_reports().collect::<Vec<_>>()[..]
        else {
            panic!("one report of the scan's own engine")
        };
        assert_eq!(explanation.source_state, Some(SourceState::Empty));
        assert_eq!(explanation.source_reason.as_deref(), Some("native task read was empty"));
        assert!(explanation.entries.is_empty());
        assert_eq!(culprit_mssql::facts::scan::task_space(&report.snapshot), Some(&capture));

        culprit_mssql::facts::scan::task_space_mut(&mut snapshot).unwrap().observed_until =
            "2026-11-13T09:59:59Z".into();
        let report = {
            let snapshot = snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert_eq!(report.sections.engine_reports().count(), 0);
        let unavailable = report.snapshot.sources.iter().find(|outcome| outcome.source == source).unwrap();
        assert_eq!(unavailable.state, SourceState::Unavailable);
        assert_eq!(unavailable.reason_text(), Some(t!("view.task_space.invalid_capture").as_str()));
        assert!(
            culprit_mssql::facts::scan::task_space(&report.snapshot).is_some(),
            "invalid native input remains available"
        );
        assert!(report.snapshot.notes.iter().any(|note| note.collector == source));
    }

    fn mixed_lock_clock_snapshot() -> Snapshot {
        use culprit_model::catalog::Setting;
        use culprit_model::waits::WaitClass;
        use culprit_portable_roster::engine_ids::MYSQL;
        let mut snapshot = crate::analysis::waits::snapshot_with(MYSQL);
        snapshot.server.product = "MariaDB 11.8.9".into();
        snapshot.settings = [("slow_query_log", "on"), ("long_query_time", "1"), ("log_output", "NOT_A_TABLE")]
            .into_iter()
            .map(|(name, value)| Setting {
                name: name.into(),
                value: value.into(),
                default_value: None,
                scope: "server".into(),
            })
            .collect();
        let mut query = crate::analysis::support::tests::sample();
        query.logical_reads = None;
        query.total_time_ms = 2500.0;
        query.waits = vec![WaitStat {
            mechanism: None,
            category: WaitClass::Lock.category().into(),
            wait_type: None,
            wait_ms: Some(50.0),
            tasks: None,
        }];
        let mut logged = query.clone();
        logged.max_time_ms = Some(1500.0);
        query.max_time_ms = Some(60.0);
        snapshot.workload.as_mut().unwrap().queries = vec![logged, query];
        snapshot.notes.clear();
        snapshot
    }

    #[test]
    fn prepare_respects_an_empty_registry_instead_of_importing_a_native_clock_rule() {
        use culprit_model::waits::WaitClass;
        let mut snapshot = mixed_lock_clock_snapshot();
        snapshot.settings[2].value = "FILE, TABLE".into();
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&snapshot.server.engine).unwrap();
        let analyze = |pipeline: Pipeline| pipeline.run_admitted(snapshot.clone(), &roster, owner).unwrap();
        let native = analyze(Pipeline::builtin());
        let custom = analyze(Pipeline::builtin().with_policies(Arc::default()));
        assert_eq!(native.snapshot.queries()[0].observed_wait_ms(WaitClass::Lock), None);
        assert_eq!(native.snapshot.queries()[1].observed_wait_ms(WaitClass::Lock), Some(50.0));
        assert_eq!(custom.snapshot.queries().len(), 2);
        assert!(custom.snapshot.queries().iter().all(|q| q.observed_wait_ms(WaitClass::Lock) == Some(50.0)));
    }

    #[test]
    fn lock_clock_exclusions_follow_the_exact_recorded_measurement() {
        use culprit_model::waits::WaitClass;
        use culprit_portable_roster::engine_ids::MYSQL;
        let mut snapshot = mixed_lock_clock_snapshot();
        let roster = culprit_portable_roster::builtin_roster();
        let owner = roster.require(&MYSQL).unwrap();
        let context = PrepareContext {
            engine: culprit_model::engine_access::EngineAccess::admitted(owner),
            roster: &roster,
            policies: crate::engines::builtin_analysis_policies(),
        };
        super::lock_time_that_counts_the_run(&mut snapshot, context);
        assert!(snapshot.notes.is_empty());
        assert!(snapshot.queries().iter().all(|q| q.observed_wait_ms(WaitClass::Lock) == Some(50.0)));

        snapshot.settings[2].value = "FILE, TABLE".into();
        super::lock_time_that_counts_the_run(&mut snapshot, context);
        assert_eq!(snapshot.queries()[0].observed_wait_ms(WaitClass::Lock), None);
        assert_eq!(snapshot.queries()[1].observed_wait_ms(WaitClass::Lock), Some(50.0));
        assert_eq!(snapshot.notes.len(), 1);
    }

    #[test]
    fn preparation_preserves_worker_io_totals_above_or_below_statement_elapsed_time() {
        let original: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/postgres-demo.json")).unwrap();
        for engine in culprit_portable_roster::builtin_roster().engines().map(|owner| owner.id()) {
            for ratio in [0.5, 2.0] {
                let mut s = original.clone();
                s.server.engine = engine.clone();
                s.identity = None;
                s.observations.clear();
                s.server.capabilities = vec![Capability::WaitStats];
                s.notes.clear();
                let workload = s.workload.as_mut().unwrap();
                workload.queries.clear();
                let total = workload.total_time_ms;
                s.waits = vec![WaitStat {
                    mechanism: None,
                    category: "IO".into(),
                    wait_type: None,
                    wait_ms: Some(total * ratio),
                    tasks: None,
                }];
                for step in preparation() {
                    let roster = culprit_portable_roster::builtin_roster();
                    let engine = roster.require(&s.server.engine).unwrap();
                    step.prepare_in_roster(
                        &mut s,
                        PrepareContext {
                            engine: culprit_model::engine_access::EngineAccess::admitted(engine),
                            roster: &roster,
                            policies: crate::engines::builtin_analysis_policies(),
                        },
                    )
                    .unwrap();
                }
                assert_eq!(s.waits.len(), 1, "{engine:?}, ratio={ratio}");
                assert_eq!(s.waits[0].wait_ms, Some(total * ratio));
                assert!(s.server.has(Capability::WaitStats));
                assert!(s.waits.iter().all(|wait| wait.category != "Other"));
            }
        }
    }

    #[test]
    fn page_wait_replay_preserves_native_coverage_and_withholds_invalid_capture_explanations() {
        use crate::telemetry::PageWaitSnapshot;
        use culprit_model::coverage::{SourceOutcome, SourceState};
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let source = "embedded.page-observations";
        let capture = PageWaitSnapshot {
            source: source.into(),
            observed_from: "2026-11-13T10:00:00Z".into(),
            observed_until: "2026-11-13T10:00:01Z".into(),
            observations: Vec::new(),
        };
        culprit_mssql::facts::scan::set_page_waits(&mut snapshot, Some(capture.clone())).unwrap();
        snapshot.sources.push(SourceOutcome {
            source: culprit_model::SourceId::parse(source).unwrap(),
            state: SourceState::Partial,
            reason: Some(culprit_model::LocalizedText::engine("bounded coordinator observations")),
        });
        let report = {
            let snapshot = snapshot.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let explanation = crate::test_support::page_waits(&report.sections).unwrap();
        assert_eq!(explanation.source_state, Some(SourceState::Partial));
        assert_eq!(explanation.source_reason.as_deref(), Some("bounded coordinator observations"));
        assert!(explanation.entries.is_empty());
        assert_eq!(culprit_mssql::facts::scan::page_waits(&report.snapshot), Some(&capture));

        culprit_mssql::facts::scan::page_waits_mut(&mut snapshot).unwrap().observed_until =
            "2026-11-13T09:59:59Z".into();
        let report = {
            let snapshot = snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(crate::test_support::page_waits(&report.sections).is_none());
        let unavailable = report.snapshot.sources.iter().find(|outcome| outcome.source == source).unwrap();
        assert_eq!(unavailable.state, SourceState::Unavailable);
        assert_eq!(unavailable.reason_text(), Some(t!("view.page_waits.invalid_capture").as_str()));
        assert!(report.snapshot.notes.iter().any(|note| note.collector == source));
        assert!(
            culprit_mssql::facts::scan::page_waits(&report.snapshot).is_some(),
            "invalid input remains available for diagnosis"
        );
    }

    #[test]
    fn database_reports_reject_conflicting_claimed_membership_but_keep_unowned_native_context() {
        use crate::telemetry::*;
        use culprit_model::{
            ActivityScopeBasis,
            coverage::{SourceOutcome, SourceState},
            wait_resources::WaitResourceKind,
        };
        use culprit_mssql::request_work::{
            memory::{ExecutionGrantState, RequestGrantAssociation},
            page_waits::PageWaitResolution,
        };
        use culprit_mssql_portable::reports::admission::GrantStatementRelationship;
        use culprit_protocol::{NativeReadContext, SourcePartition};
        let has_memory = |report: &Report| {
            let of_memory = |own: &crate::EngineReport| {
                matches!(own, crate::EngineReport::Mssql(culprit_mssql::own_reports::MssqlReport::RequestMemory(_)))
            };
            report.sections.engine_reports().any(of_memory)
        };
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let mut grant: crate::telemetry::ExecutionGrantObservation =
            culprit_mssql::test_support::request_memory::observation("61", ExecutionGrantState::Granted);
        culprit_mssql::test_support::request_memory::associated(&mut grant);
        grant.request.as_mut().unwrap().database = Some(snapshot.server.database.clone());
        let read = RequestMemorySnapshot {
            context: NativeReadContext {
                target: culprit_model::identity::DatabaseIdentity::server(
                    snapshot.server.engine.clone(),
                    &snapshot.server.database,
                    "fixture.invalid",
                    1433,
                    None,
                )
                .into(),
                partition: SourcePartition::InstanceLocal { member: None, epoch: None },
                observed_from: grant.observed_at.clone(),
                observed_until: grant.observed_at.clone(),
                database_writable: None,
            },
            source: grant.source.clone(),
            observed_at: grant.observed_at.clone(),
            observations: vec![grant.clone()],
        };
        culprit_mssql::facts::scan::set_request_memory(&mut snapshot, Some(read)).unwrap();
        let mut page: crate::telemetry::PageWaitObservation =
            culprit_mssql::test_support::page_waits::waiting("61", WaitResourceKind::MemoryPage);
        page.request.database = Some(snapshot.server.database.clone());
        culprit_mssql::facts::scan::set_page_waits(
            &mut snapshot,
            Some(PageWaitSnapshot {
                source: page.source.clone(),
                observed_from: page.observed_from.clone(),
                observed_until: page.observed_until.clone(),
                observations: vec![page.clone()],
            }),
        )
        .unwrap();
        for source in [&grant.source, &page.source] {
            snapshot.sources.push(SourceOutcome {
                source: culprit_model::SourceId::parse(source).unwrap(),
                state: SourceState::Partial,
                reason: None,
            });
        }
        let valid = {
            let snapshot = snapshot.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(has_memory(&valid) && crate::test_support::page_waits(&valid.sections).is_some());

        let mut foreign = snapshot.clone();
        culprit_mssql::facts::scan::request_memory_mut(&mut foreign).unwrap().observations[0]
            .request
            .as_mut()
            .unwrap()
            .database = Some("foreign-database-canary".into());
        culprit_mssql::facts::scan::page_waits_mut(&mut foreign).unwrap().observations[0].request.database =
            Some("foreign-database-canary".into());
        let rejected = {
            let snapshot = foreign;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(!has_memory(&rejected) && crate::test_support::page_waits(&rejected.sections).is_none());
        for source in [&grant.source, &page.source] {
            assert_eq!(
                rejected.snapshot.sources.iter().find(|outcome| *outcome.source == **source).unwrap().state,
                SourceState::Unavailable
            );
        }
        assert_eq!(
            culprit_mssql::facts::scan::page_waits(&rejected.snapshot).unwrap().observations[0]
                .request
                .database
                .as_deref(),
            Some("foreign-database-canary")
        );

        let grant = &mut culprit_mssql::facts::scan::request_memory_mut(&mut snapshot).unwrap().observations[0];
        grant.request = None;
        grant.scope = None;
        grant.request_association = RequestGrantAssociation::InsufficientEvidence;
        grant.statement_relationship = GrantStatementRelationship::Unresolved;
        let page = &mut culprit_mssql::facts::scan::page_waits_mut(&mut snapshot).unwrap().observations[0];
        page.request.scope = ActivityScopeBasis::OtherDatabase;
        page.request.database = Some("foreign-database-canary".into());
        page.target = None;
        page.statement_identity = None;
        page.plan_identity = None;
        page.resolution = PageWaitResolution::OutsideDatabase;
        let unowned = {
            let snapshot = snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(has_memory(&unowned) && crate::test_support::page_waits(&unowned.sections).is_some());
        assert_eq!(crate::test_support::page_waits(&unowned.sections).unwrap().entries.len(), 1);
    }
}
