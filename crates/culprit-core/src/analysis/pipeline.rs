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

use super::{RegisteredCheck, portable::ScanInputs};
use crate::{Check, CollectorNote, Finding, Report, SnapshotDraft as Snapshot};
use culprit_check_kit::Contributions;
use culprit_model::finding::LockedCheck;
use culprit_model::t;

mod configured_log_rates;
mod connection_outcomes;
mod counter_ratios;
mod jobs;
mod maintenance_progress;
mod mssql;
mod mysql;
mod operational_reports;
mod recorded_operational;
mod replication;
mod runtime_populations;
mod statement_work;
mod wait_counters;

/// A step that corrects the snapshot before any check reads it. It changes what the data says only where the data
/// contradicts itself or the database (a plan older than the table it describes), never to hide a problem.
pub trait Prepare: Send + Sync {
    /// What it corrects, in a few words.
    fn name(&self) -> &str;
    fn prepare_in_roster(
        &self,
        snapshot: &mut Snapshot,
        engine: crate::EngineAccess,
        roster: &crate::Roster,
    ) -> crate::Result<()>;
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
        engine: crate::EngineAccess,
        engines: crate::CheckEngines<'_>,
    ) -> Vec<crate::RefinementDecision>;
}

/// A built-in preparation step: a name and a function.
pub(crate) struct Step<F> {
    pub name: &'static str,
    pub run: F,
}

impl Prepare for Step<fn(&mut Snapshot, crate::EngineAccess)> {
    fn name(&self) -> &str {
        self.name
    }

    fn prepare_in_roster(
        &self,
        snapshot: &mut Snapshot,
        engine: crate::EngineAccess,
        _: &crate::Roster,
    ) -> crate::Result<()> {
        (self.run)(snapshot, engine);
        Ok(())
    }
}

struct PlanCatalogStep {
    name: &'static str,
    project: fn(crate::ResolvedSnapshot<'_>) -> crate::ResolveResult<Vec<Option<crate::Plan>>>,
}

impl PlanCatalogStep {
    fn apply(snapshot: &mut Snapshot, plans: Vec<Option<crate::Plan>>) {
        if let Some(workload) = &mut snapshot.workload {
            for (query, plan) in workload.queries.iter_mut().zip(plans) {
                query.plan = plan;
            }
        }
    }
}

impl Prepare for PlanCatalogStep {
    fn name(&self) -> &str {
        self.name
    }

    fn prepare_in_roster(
        &self,
        snapshot: &mut Snapshot,
        engine: crate::EngineAccess,
        roster: &crate::Roster,
    ) -> crate::Result<()> {
        let owner = roster.require(&engine.id())?;
        let admitted = crate::ResolvedSnapshot::open(snapshot, roster, owner)?;
        let plans = (self.project)(admitted)?;
        Self::apply(snapshot, plans);
        Ok(())
    }
}

/// The built-in preparation steps, in the order they run.
fn preparation() -> Vec<Arc<dyn Prepare>> {
    let step = |name: &'static str, run: fn(&mut Snapshot, crate::EngineAccess)| {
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
        step("index availability and maintenance follow the engine", |s, engine| {
            let profile = engine.profile();
            for i in &mut s.indexes {
                i.state = Some(if i.is_disabled {
                    profile.inactive_index_state(profile.server_policy(&s.server))
                } else {
                    crate::IndexState::Active
                });
                if i.maintained.is_none() {
                    i.maintained = match i.state {
                        Some(crate::IndexState::Disabled) => Some(false),
                        Some(crate::IndexState::Invalid) => None,
                        _ => Some(true),
                    };
                }
            }
        }),
        step("CTE writes named for their base table", |snapshot, engine| {
            if let Some(workload) = &mut snapshot.workload {
                crate::sql::resolve_write_targets_for_grammar(&mut workload.queries, engine.grammar());
            }
        }),
        Arc::new(PlanCatalogStep {
            name: "plans captured before a column changed type",
            project: crate::analysis::plan_catalog::mark_snapshot_in,
        }),
        Arc::new(PlanCatalogStep {
            name: "MySQL's possible keys named with their columns",
            project: crate::analysis::plan_catalog::mark_snapshot_keys_in,
        }),
        step("plan operators marked with their index's kind", |snapshot, _| {
            crate::analysis::plan_catalog::mark_snapshot_index_kinds(snapshot)
        }),
        step("health counters graded only on the evidence", |snapshot, access| {
            crate::analysis::pressure::grade_on_evidence_in(snapshot, access)
        }),
        step("MariaDB's lock time unknown where it counts the whole run", |snapshot, engine| {
            lock_time_that_counts_the_run(snapshot, engine)
        }),
        step("a scan's filter judged by what its runs measured", crate::analysis::indexes::mark_measured_kept),
    ]
}

/// A workload is graded on its own period fields; this checks what they add up to. One that doesn't isolate this
/// database, or that names another, is left unassessed; a length nobody can stand behind (bounds the wrong way round, or
/// a window whose bounds and length disagree) is unknown, not a rate's denominator.
fn measurement_context(snapshot: &mut Snapshot) {
    use culprit_model::MeasurementScope;
    let Some(context) = snapshot.identified_measurement() else { return };
    let reason = if context.scope != MeasurementScope::Database {
        Some(t!("pipeline.note.workload_not_isolated"))
    } else if !snapshot.identity_names_this_database() {
        Some(t!("pipeline.note.workload_of_another_database"))
    } else {
        None
    };
    if let Some(message) = reason {
        snapshot.workload = None;
        snapshot.notes.push(CollectorNote {
            collector: "workload".into(),
            message: crate::LocalizedText::raw(message),
            table: None,
        });
        return;
    }
    if let Some(workload) = &mut snapshot.workload {
        workload.window_hours = context.period.hours();
    }
}

/// With the slow query log writing to a table, MariaDB reports a logged statement's whole run as its lock time
/// ([`crate::signals::lock_time_counts_the_run`]): 49,963.3 ms of lock in a run of 49,963.9 ms. The real lock time isn't
/// kept, so it is unknown (`None`, and no lock wait), never read as waiting by any check (what a heavy query waited
/// on, how long reads waited on writes). The slow log's own total of lock time is made of such runs too. A note says so.
fn lock_time_that_counts_the_run(snapshot: &mut Snapshot, engine: crate::EngineAccess) {
    let Some(workload) = snapshot.workload.as_ref() else { return };
    let logged_runs = workload.kind() == Some(crate::WorkloadKind::SlowLog);
    let inflated: Vec<String> = workload
        .queries
        .iter()
        .filter(|q| crate::analysis::signals::lock_time_counts_the_run_in(snapshot, q, engine))
        .filter(|q| q.observed_wait_ms(crate::telemetry::WaitClass::Lock).is_some())
        .map(|q| q.id.clone())
        .collect();
    if inflated.is_empty() {
        return;
    }
    if let Some(workload) = snapshot.workload.as_mut() {
        for q in workload.queries.iter_mut().filter(|q| inflated.contains(&q.id)) {
            q.invalidate_wait_class(crate::telemetry::WaitClass::Lock);
        }
    }
    if logged_runs {
        snapshot.waits.retain(|w| {
            crate::telemetry::WaitClass::from_label(&w.category) != Some(crate::telemetry::WaitClass::Lock)
        });
    }
    snapshot.notes.push(CollectorNote {
        collector: "workload".into(),
        message: crate::LocalizedText::raw(t!(
            "pipeline.note.mariadb_lock_time",
            n = inflated.len(),
            count = inflated.len().to_string()
        )),
        table: None,
    });
}

/// The stages and what runs in each.
#[derive(Clone)]
pub struct Pipeline {
    prepare: Vec<Arc<dyn Prepare>>,
    checks: Vec<RegisteredCheck>,
    refine: Vec<Arc<dyn Refine>>,
    extensions: Vec<crate::AnalysisExtension>,
}

impl Pipeline {
    /// Culprit's own steps, checks and rules.
    pub fn builtin() -> Self {
        Pipeline {
            prepare: preparation(),
            checks: crate::analysis::all(),
            refine: crate::analysis::refine::rules(),
            extensions: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn without_checks(mut self) -> Self {
        self.checks.clear();
        self
    }

    pub fn with_check_in(mut self, check: Arc<dyn Check>, engines: crate::CheckEngines<'_>) -> Self {
        let id = check.info_in(engines).id;
        if !self.checks.iter().any(|c| c.info_in(engines).id == id) {
            self.extensions.push(crate::AnalysisExtension {
                stage: crate::AnalysisStage::Check,
                id: id.into_string(),
                version: check.version().map(str::to_string),
            });
            self.checks.push(RegisteredCheck::extension(check));
        }
        self
    }

    /// Adds a preparation step after the built-in ones.
    pub fn with_prepare(mut self, step: Arc<dyn Prepare>) -> Self {
        self.extensions.push(crate::AnalysisExtension {
            stage: crate::AnalysisStage::Prepare,
            id: step.name().into(),
            version: step.version().map(str::to_string),
        });
        self.prepare.push(step);
        self
    }

    /// Adds a rule after the built-in ones, before ranking.
    pub fn with_refine(mut self, rule: Arc<dyn Refine>) -> Self {
        self.extensions.push(crate::AnalysisExtension {
            stage: crate::AnalysisStage::Refine,
            id: rule.name().into(),
            version: rule.version().map(str::to_string),
        });
        self.refine.push(rule);
        self
    }

    /// Every check, in run order.
    pub fn checks(&self) -> &[RegisteredCheck] {
        &self.checks
    }

    pub fn run_admitted(
        &self,
        snapshot: Snapshot,
        roster: &crate::Roster,
        engine: crate::ResolvedEngine,
    ) -> crate::Result<Report> {
        self.run_with_contributions(snapshot, roster, engine, &Contributions::default())
    }

    /// Run checks over the admitted snapshot and contributions from its original acquisition.
    pub fn run_with_contributions(
        &self,
        snapshot: Snapshot,
        roster: &crate::Roster,
        engine: crate::ResolvedEngine,
        contributions: &Contributions,
    ) -> crate::Result<Report> {
        let engine = crate::ResolvedSnapshot::open(&snapshot, roster, engine)?.engine();
        self.run_in(
            snapshot,
            crate::EngineAccess::admitted(engine),
            crate::CheckEngines::Admitted(roster),
            contributions,
        )
    }

    pub(crate) fn analyze_admitted(
        snapshot: Snapshot,
        extra: &[Arc<dyn Check>],
        roster: &crate::Roster,
        engine: crate::ResolvedEngine,
    ) -> crate::Result<Report> {
        let engine = crate::ResolvedSnapshot::open(&snapshot, roster, engine)?.engine();
        let engines = crate::CheckEngines::Admitted(roster);
        let pipeline =
            extra.iter().fold(Self::builtin(), |pipeline, check| pipeline.with_check_in(check.clone(), engines));
        pipeline.run_in(snapshot, crate::EngineAccess::admitted(engine), engines, &Contributions::default())
    }

    fn run_in(
        &self,
        mut snapshot: Snapshot,
        mut engine: crate::EngineAccess,
        engines: crate::CheckEngines<'_>,
        supplied: &Contributions,
    ) -> crate::Result<Report> {
        let roster = engines.roster();
        let evidence =
            crate::ReportEvidence { input: Box::new(snapshot.clone()), collected: None, recorded_changes: Vec::new() };
        let check_ids = || self.checks.iter().map(|c| c.info_in(engines).id.into_string()).collect();
        let mut provenance = crate::AnalysisProvenance {
            analyzer: crate::ComponentVersion::package(
                "culprit-checks",
                env!("CARGO_PKG_VERSION"),
                option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
            ),
            pipeline: crate::PipelineProvenance {
                prepare: self.prepare.iter().map(|s| s.name().into()).collect(),
                checks: Vec::new(),
                refine: self.refine.iter().map(|r| r.name().into()).collect(),
            },
            extensions: self.extensions.clone(),
            origin: crate::AnalysisOrigin::Snapshot,
            collection: None,
            previous_analyzer: None,
            baselines: snapshot.baseline_references_for(engine.id()),
        };
        for step in &self.prepare {
            step.prepare_in_roster(&mut snapshot, engine, roster)?;
            engine.after_prepare(snapshot.server.engine.clone())?;
            roster.admit_value(&snapshot)?;
        }
        provenance.pipeline.checks = check_ids();
        let provenance = Some(provenance);
        let mut operational = operational_reports::explain(&mut snapshot, engine);
        let jobs_report = jobs::explain(&mut snapshot, engine, roster)?;
        let source = crate::ResolvedSnapshot::open(&snapshot, roster, engine.resolved())?;
        // A prepare step may correct evidence, but it cannot transfer supplied evidence to a different acquisition.
        if supplied != &Contributions::default()
            && (snapshot.id != evidence.input.id
                || snapshot.taken_at != evidence.input.taken_at
                || snapshot.identity != evidence.input.identity
                || snapshot.server.database != evidence.input.server.database)
        {
            return Err(crate::EngineRefusal::InvalidSource.into());
        }
        let inputs = ScanInputs::new(source)?;
        let mut contributions = inputs.contributions(supplied)?;
        crate::analysis::jobs::bind_contribution(source, jobs_report.as_ref(), &mut contributions)?;
        let scan = inputs.scan(&contributions)?;
        if scan.dashboard_signals().is_some() {
            return Err(culprit_model::error_detail::DeliveryProblem::UnsupportedSchema.error());
        }
        operational.jobs = jobs_report.map(Box::new);
        operational.job_section = scan.jobs().cloned().map(Box::new);
        for section in scan.sections() {
            let sections = operational.sections.get_or_insert_with(Vec::new);
            match sections.iter().find(|existing| existing.header.id == section.header.id) {
                Some(existing) if existing != section => return Err(crate::EngineRefusal::InvalidSource.into()),
                Some(_) => {}
                None => sections.push(section.clone()),
            }
        }
        let mut findings = Vec::new();
        let mut locked = Vec::new();
        let mut assessments = Vec::new();
        for check in &self.checks {
            let info = engines.restrict(check.info_in(engines));
            if !info.engines.contains(&snapshot.server.engine) {
                continue;
            }
            let missing = crate::analysis::missing_for(&info, &snapshot.server);
            let mut assessment = crate::CheckAssessment {
                check: info.id.to_string(),
                title: info.title.clone(),
                status: crate::CheckStatus::Assessed,
                reason: None,
                assessed_queries: Vec::new(),
            };
            if !missing.is_empty() {
                assessment.status = crate::CheckStatus::Unavailable;
                assessment.reason = Some(
                    missing
                        .iter()
                        .map(|c| {
                            snapshot
                                .server
                                .missing
                                .iter()
                                .find(|m| m.capability == *c)
                                .map(|m| m.reason.to_string())
                                .unwrap_or_else(|| t!("pipeline.not_collected", capability = format!("{c:?}")))
                        })
                        .collect::<Vec<_>>()
                        .join(" "),
                );
                assessments.push(assessment);
                locked.push(LockedCheck { check: info, missing });
                continue;
            }
            use crate::{CheckEvidence, CheckStatus};
            match check.evidence_in(&snapshot, engine) {
                CheckEvidence::Available => {}
                CheckEvidence::Unavailable(reason) => {
                    assessment.status = CheckStatus::Unavailable;
                    assessment.reason = Some(reason);
                }
                CheckEvidence::Insufficient(reason) => {
                    assessment.status = CheckStatus::InsufficientEvidence;
                    assessment.reason = Some(reason);
                }
                CheckEvidence::Queries { assessed, reason } => {
                    if reason.is_some() {
                        assessment.status = CheckStatus::InsufficientEvidence;
                    }
                    assessment.reason = reason;
                    assessment.assessed_queries = assessed;
                }
                CheckEvidence::NotApplicable(reason) => {
                    assessment.status = CheckStatus::NotApplicable;
                    assessment.reason = Some(reason);
                }
            }
            let run = !matches!(assessment.status, CheckStatus::Unavailable | CheckStatus::NotApplicable);
            assessments.push(assessment);
            if !run {
                continue;
            }
            let emitted = check.run_prepared(source, &scan)?;
            roster.admit_value(&emitted)?;
            findings.extend(emitted);
        }
        let mut refinement = Vec::new();
        for rule in &self.refine {
            let decisions = rule.refine_traced_in(&snapshot, &mut findings, engine, engines);
            roster.admit_value(&(&findings, &decisions))?;
            refinement.extend(decisions);
        }
        for f in &mut findings {
            f.facts.plan_timeline = None;
            f.actionability = if f.inactive {
                crate::Actionability::History
            } else if f.actionability == crate::Actionability::OptionalImprovement {
                if f.severity == crate::Severity::Low {
                    crate::Actionability::OptionalImprovement
                } else {
                    crate::Actionability::NeedsAttention
                }
            } else {
                f.actionability
            };
        }
        rank(&mut findings);
        crate::analysis::pressure::grade_findings(&mut snapshot, &findings);
        let summary = crate::analysis::summary::summarize_in(&snapshot, &findings, engine);
        crate::analysis::plan_advice::annotate_admitted_plans(&mut snapshot, engine, engines.plans())?;
        for assessment in &mut assessments {
            if findings.iter().any(|f| *f.check == *assessment.check) {
                assessment.status = crate::CheckStatus::Findings;
            }
        }
        // Callback output has already been checked. Validate the derived operational projection independently.
        roster.admit_value(&operational)?;
        let report = Report {
            operational,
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
    let captured = snapshot.native_failures_fact()?;
    let source_id = crate::analysis::views::native_failures::primary_source(captured)?.to_string();
    let source = snapshot.sources.iter().find(|source| *source.source == *source_id);
    let result = crate::analysis::native_failures::explain(captured, source);
    if result.is_err() && captured.engine() != snapshot.server.engine.clone() {
        return None;
    }
    admit_explanation(snapshot, source_id, crate::message!("view.native_failures.invalid_capture"), result)
}

pub(crate) fn admit_explanation<R>(
    snapshot: &mut Snapshot,
    source_id: String,
    message: crate::i18n::Message,
    explained: crate::Result<R>,
) -> Option<R> {
    match explained {
        Ok(report) => Some(report),
        Err(_) => {
            snapshot.record_unavailable_evidence(&source_id, message);
            None
        }
    }
}

/// Active findings first, then by severity, then by impact. Severity already weighs a finding's share of database time
/// with the time behind it: a Low finding with a large share of a quiet database's few milliseconds (or a warning the
/// plan says is harmless) never tops a Medium one.
fn rank(findings: &mut [Finding]) {
    culprit_checks::rank_by(findings, |finding| &finding.base);
}

#[cfg(test)]
mod check_contributions_tests;
#[cfg(test)]
mod owner_output_tests;

#[cfg(test)]
mod tests {
    use super::{Arc, Pipeline, Prepare, Snapshot, preparation, t};
    use crate::WaitStat;
    use culprit_model::Capability;

    fn compilation_snapshot() -> Snapshot {
        use crate::{CompilationMemory, ResetMarker, SourceOutcome, SourceState, telemetry::*};
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let source = "embedded.compilation-observations";
        let native = MssqlQueryCompilation {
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
            compilations: "9007199254740993".into(),
            last_compile_at: "2020-01-01T11:59:00.1533333Z".into(),
            average_duration_us: 1500.5,
            timings: Default::default(),
            memory: Some(CompilationMemory { average_kb: Some(2048.5), last_kb: Some(0.0), maximum_kb: Some(16384.0) }),
            seconds_since_first_compile: 21600,
            reset: ResetMarker::Unknown,
        };
        crate::facts::mssql::set_query_compilation(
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
        );
        snapshot.sources.push(SourceOutcome {
            source: culprit_model::SourceId::parse(source).unwrap(),
            state: SourceState::Collected,
            reason: Some(crate::LocalizedText::raw("independently retained database compilation totals")),
        });
        snapshot
    }

    #[test]
    fn compilation_replay_uses_the_same_pure_report_and_keeps_native_lifetimes_outside_read_bounds() {
        use crate::telemetry::ObservationBounds;
        let snapshot = compilation_snapshot();
        let native = crate::facts::mssql::query_compilation(&snapshot).unwrap();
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
        let expected = crate::analysis::compilation::explain(crate::analysis::compilation::CompilationEvidence {
            engine: crate::analysis::test_access(&crate::engine_ids::MSSQL),
            context: native.context.as_ref(),
            observations: &rows,
            source: Some(source),
            definitions: None,
        })
        .unwrap();
        let original = native.clone();
        let report = {
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert_eq!(
            serde_json::to_value(report.query_compilation.as_ref().unwrap()).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        assert_eq!(crate::facts::mssql::query_compilation(&report.snapshot), Some(&original));
        let entry = &report.query_compilation.as_ref().unwrap().entries[0];
        assert!(
            entry.metrics.iter().any(|metric| metric.is("view.compilation.metric.count")
                && metric.text.as_deref() == Some("9007199254740993"))
        );
        assert!(entry.metrics.iter().any(|metric| metric.is("common.metric.compile_memory_last") && metric.text.as_deref() == Some("0 KiB")));
    }

    #[test]
    fn a_validated_empty_compilation_point_does_not_rewrite_collected_global_totals() {
        use crate::SourceState;
        let mut snapshot = compilation_snapshot();
        crate::facts::mssql::query_compilation_mut(&mut snapshot).unwrap().observations.clear();
        let native = crate::facts::mssql::query_compilation(&snapshot).cloned().unwrap();
        let original_source = snapshot.sources.iter().find(|source| *source.source == *native.source).cloned().unwrap();
        let report = {
            let snapshot = snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let explanation = report.query_compilation.as_ref().unwrap();
        assert_eq!(explanation.source_state, Some(SourceState::Empty));
        assert!(explanation.entries.is_empty());
        assert_eq!(explanation.source_reason.as_deref(), original_source.reason_text());
        assert_eq!(
            report.snapshot.sources.iter().find(|source| *source.source == *native.source),
            Some(&original_source)
        );
        assert_eq!(crate::facts::mssql::query_compilation(&report.snapshot), Some(&native));
    }

    #[test]
    fn partial_unavailable_and_unknown_compilation_visibility_are_not_upgraded_by_replay() {
        use crate::SourceState;
        for (state, empty) in [
            (Some(SourceState::Partial), false),
            (Some(SourceState::Partial), true),
            (Some(SourceState::Unavailable), true),
            (None, false),
        ] {
            let mut snapshot = compilation_snapshot();
            let native = crate::facts::mssql::query_compilation_mut(&mut snapshot).unwrap();
            if empty {
                native.observations.clear();
            }
            let source_name = native.source.clone();
            if let Some(state) = state {
                snapshot.sources.iter_mut().find(|source| *source.source == *source_name).unwrap().state = state;
            } else {
                snapshot.sources.retain(|source| *source.source != *source_name);
            }
            let original = crate::facts::mssql::query_compilation(&snapshot).cloned();
            let report = {
                let snapshot = snapshot;
                let roster =
                    culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            };
            let explanation = report.query_compilation.as_ref().unwrap();
            assert_eq!(explanation.source_state, state);
            assert_eq!(explanation.entries.is_empty(), empty);
            assert_eq!(
                report.snapshot.sources.iter().find(|source| *source.source == *source_name).map(|source| source.state),
                state
            );
            assert_eq!(crate::facts::mssql::query_compilation(&report.snapshot), original.as_ref());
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
                _: crate::EngineAccess,
                _: &crate::Roster,
            ) -> crate::Result<()> {
                if self.replace_root {
                    snapshot.server.engine = crate::engine_ids::POSTGRES;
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
                _: crate::EngineAccess,
                _: &crate::Roster,
            ) -> crate::Result<()> {
                self.0.store(true, Ordering::Relaxed);
                Ok(())
            }
        }

        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../../fixtures/sqlite-demo.json")).unwrap();
        let roster = culprit_portable_roster::builtin_subset(&[crate::engine_ids::SQLITE]).unwrap();
        let owner = roster.require(&crate::engine_ids::SQLITE).unwrap();
        for (plan_owner, replace_root) in
            [(crate::engine_ids::MYSQL, false), (crate::engine_ids::MYSQL, true), (crate::engine_ids::SQLITE, false)]
        {
            let ran = Arc::new(AtomicBool::new(false));
            let mut pipeline = Pipeline::builtin().without_checks();
            pipeline.prepare.clear();
            let pipeline = pipeline
                .with_prepare(Arc::new(SetPlanOwner { plan_owner: plan_owner.clone(), replace_root }))
                .with_prepare(Arc::new(Observe(ran.clone())));
            let result = pipeline.run_admitted(snapshot.clone(), &roster, owner);
            if plan_owner == crate::engine_ids::SQLITE {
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
        use crate::{SourceState, telemetry::*};
        for defect in ["clock", "duplicate", "native-key"] {
            let mut snapshot = compilation_snapshot();
            let native = crate::facts::mssql::query_compilation_mut(&mut snapshot).unwrap();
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
                    compilation.compilations = "9007199254740994".into();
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
            assert!(report.query_compilation.is_none(), "{defect}");
            assert_eq!(crate::facts::mssql::query_compilation(&report.snapshot), Some(&original), "{defect}");
            let failed = report.snapshot.sources.iter().find(|source| *source.source == *original.source).unwrap();
            assert_eq!(failed.state, SourceState::Unavailable);
            assert_eq!(failed.reason_text(), Some(t!("view.compilation.invalid").as_str()));
            assert!(report.snapshot.notes.iter().any(|note| note.collector == original.source));
        }
    }

    #[test]
    fn task_space_replay_keeps_empty_custom_source_coverage_and_withholds_invalid_clocks() {
        use crate::{SourceOutcome, SourceState, telemetry::TaskSpaceSnapshot};
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let source = "embedded.task-observations";
        let capture = TaskSpaceSnapshot {
            source: source.into(),
            observed_from: "2026-11-13T10:00:00Z".into(),
            observed_until: "2026-11-13T10:00:01Z".into(),
            observations: Vec::new(),
        };
        crate::facts::mssql::set_task_space(&mut snapshot, Some(capture.clone()));
        snapshot.sources.push(SourceOutcome {
            source: culprit_model::SourceId::parse(source).unwrap(),
            state: SourceState::Empty,
            reason: Some(crate::LocalizedText::raw("native task read was empty")),
        });
        let report = {
            let snapshot = snapshot.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let explanation = report.task_space.as_ref().unwrap();
        assert_eq!(explanation.source_state, Some(SourceState::Empty));
        assert_eq!(explanation.source_reason.as_deref(), Some("native task read was empty"));
        assert!(explanation.entries.is_empty());
        assert_eq!(crate::facts::mssql::task_space(&report.snapshot), Some(&capture));

        crate::facts::mssql::task_space_mut(&mut snapshot).unwrap().observed_until = "2026-11-13T09:59:59Z".into();
        let report = {
            let snapshot = snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(report.task_space.is_none());
        let unavailable = report.snapshot.sources.iter().find(|outcome| outcome.source == source).unwrap();
        assert_eq!(unavailable.state, SourceState::Unavailable);
        assert_eq!(unavailable.reason_text(), Some(t!("view.task_space.invalid_capture").as_str()));
        assert!(crate::facts::mssql::task_space(&report.snapshot).is_some(), "invalid native input remains available");
        assert!(report.snapshot.notes.iter().any(|note| note.collector == source));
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
                    step.prepare_in_roster(&mut s, crate::EngineAccess::admitted(engine), &roster).unwrap();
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
        use crate::{SourceOutcome, SourceState, telemetry::PageWaitSnapshot};
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let source = "embedded.page-observations";
        let capture = PageWaitSnapshot {
            source: source.into(),
            observed_from: "2026-11-13T10:00:00Z".into(),
            observed_until: "2026-11-13T10:00:01Z".into(),
            observations: Vec::new(),
        };
        crate::facts::mssql::set_page_waits(&mut snapshot, Some(capture.clone()));
        snapshot.sources.push(SourceOutcome {
            source: culprit_model::SourceId::parse(source).unwrap(),
            state: SourceState::Partial,
            reason: Some(crate::LocalizedText::raw("bounded coordinator observations")),
        });
        let report = {
            let snapshot = snapshot.clone();
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let explanation = report.page_waits.as_ref().unwrap();
        assert_eq!(explanation.source_state, Some(SourceState::Partial));
        assert_eq!(explanation.source_reason.as_deref(), Some("bounded coordinator observations"));
        assert!(explanation.entries.is_empty());
        assert_eq!(crate::facts::mssql::page_waits(&report.snapshot), Some(&capture));

        crate::facts::mssql::page_waits_mut(&mut snapshot).unwrap().observed_until = "2026-11-13T09:59:59Z".into();
        let report = {
            let snapshot = snapshot;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(report.page_waits.is_none());
        let unavailable = report.snapshot.sources.iter().find(|outcome| outcome.source == source).unwrap();
        assert_eq!(unavailable.state, SourceState::Unavailable);
        assert_eq!(unavailable.reason_text(), Some(t!("view.page_waits.invalid_capture").as_str()));
        assert!(report.snapshot.notes.iter().any(|note| note.collector == source));
        assert!(
            crate::facts::mssql::page_waits(&report.snapshot).is_some(),
            "invalid input remains available for diagnosis"
        );
    }

    #[test]
    fn database_reports_reject_conflicting_claimed_membership_but_keep_unowned_native_context() {
        use crate::{SourceOutcome, SourceState, WaitResourceKind, telemetry::*};
        let mut snapshot: Snapshot =
            serde_json::from_str(include_str!("../../../../fixtures/mssql-demo.json")).unwrap();
        let mut grant = crate::analysis::views::request_memory::tests::observation("61", ExecutionGrantState::Granted);
        crate::analysis::views::request_memory::tests::associated(&mut grant);
        grant.request.as_mut().unwrap().database = Some(snapshot.server.database.clone());
        snapshot.pressure.get_or_insert_default().native.request_memory = Some(RequestMemorySnapshot {
            context: NativeReadContext {
                target: crate::DatabaseIdentity::server(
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
        });
        let mut page = crate::analysis::views::page_waits::tests::observation("61", WaitResourceKind::MemoryPage);
        page.request.database = Some(snapshot.server.database.clone());
        crate::facts::mssql::set_page_waits(
            &mut snapshot,
            Some(PageWaitSnapshot {
                source: page.source.clone(),
                observed_from: page.observed_from.clone(),
                observed_until: page.observed_until.clone(),
                observations: vec![page.clone()],
            }),
        );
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
        assert!(valid.request_memory.is_some() && valid.page_waits.is_some());

        let mut foreign = snapshot.clone();
        foreign.pressure.as_mut().unwrap().native.request_memory.as_mut().unwrap().observations[0]
            .request
            .as_mut()
            .unwrap()
            .database = Some("foreign-database-canary".into());
        crate::facts::mssql::page_waits_mut(&mut foreign).unwrap().observations[0].request.database =
            Some("foreign-database-canary".into());
        let rejected = {
            let snapshot = foreign;
            let roster =
                culprit_portable_roster::builtin_subset(std::slice::from_ref(&snapshot.server.engine)).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analysis::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(rejected.request_memory.is_none() && rejected.page_waits.is_none());
        for source in [&grant.source, &page.source] {
            assert_eq!(
                rejected.snapshot.sources.iter().find(|outcome| *outcome.source == **source).unwrap().state,
                SourceState::Unavailable
            );
        }
        assert_eq!(
            crate::facts::mssql::page_waits(&rejected.snapshot).unwrap().observations[0].request.database.as_deref(),
            Some("foreign-database-canary")
        );

        let grant = &mut snapshot.pressure.as_mut().unwrap().native.request_memory.as_mut().unwrap().observations[0];
        grant.request = None;
        grant.scope = None;
        grant.request_association = RequestGrantAssociation::InsufficientEvidence;
        grant.statement_relationship = GrantStatementRelationship::Unresolved;
        let page = &mut crate::facts::mssql::page_waits_mut(&mut snapshot).unwrap().observations[0];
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
        assert!(unowned.request_memory.is_some() && unowned.page_waits.is_some());
        assert_eq!(unowned.page_waits.as_ref().unwrap().entries.len(), 1);
    }
}
