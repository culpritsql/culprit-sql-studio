//! How a snapshot becomes a report. Four stages, in this order, each a list you can read top to bottom and extend:
//!
//! 1. **Prepare**: make the snapshot say what the database says now, before anything reads it. Query Store keeps a
//!    plan's first XML, so a plan captured before a column changed type still shows the old conversion; marking it
//!    here keeps every check and every plan insight from reporting a mismatch the table no longer has.
//! 2. **Detect**: every check that applies to the engine and can run with what the login sees looks at the snapshot
//!    for one kind of problem ([`crate::all`]). A check that needs a capability the scan lacks is listed as locked,
//!    with the reason, instead of running on missing data.
//! 3. **Refine**: rules over every check's findings (`refine.rs`). Two findings about one cause become one, and a
//!    finding that rests on statements whose cost is behind them (they stopped running, or ran once) says so and ranks
//!    low. A rule here applies to every check on every engine: a false flag several checks could raise is fixed once.
//! 4. **Rank and summarize**: active findings first, by impact, then the headline.
//!
//! Before all of this, a provider's sources (Query Store, pg_stat_statements, the index usage views…) fill the snapshot,
//! and nothing after it touches a connection. An embedding application adds its own checks, preparation steps or
//! rules with [`Pipeline::with_check`], [`Pipeline::with_prepare`] and [`Pipeline::with_refine`]; they run, rank and
//! summarize exactly like the built-in ones.

use std::sync::Arc;

use culprit_core::{Check, CollectorNote, Finding, LockedCheck, Report, Snapshot, t};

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
    fn prepare_in(&self, snapshot: &mut Snapshot, engine: culprit_core::EngineAccess);
    fn prepare_in_roster(
        &self,
        snapshot: &mut Snapshot,
        engine: culprit_core::EngineAccess,
        _roster: &culprit_core::Roster,
    ) -> culprit_core::Result<()> {
        self.prepare_in(snapshot, engine);
        Ok(())
    }
    fn version(&self) -> Option<&str> {
        None
    }
}

/// A rule over all the findings, after every check ran: merge two findings about one cause, or say that a finding
/// rests on statements that are history.
pub trait Refine: Send + Sync {
    /// What it fixes, in a few words.
    fn name(&self) -> &str;
    fn refine(&self, snapshot: &Snapshot, findings: &mut Vec<Finding>);
    fn version(&self) -> Option<&str> {
        None
    }

    /// Apply the rule and expose its decisions. Existing extensions keep their original implementation; the default
    /// records invocation without pretending to know their policy. A structured rule decides before rendering prose.
    fn refine_traced_in(
        &self,
        snapshot: &Snapshot,
        findings: &mut Vec<Finding>,
        _engine: culprit_core::EngineAccess,
        _engines: culprit_core::CheckEngines<'_>,
    ) -> Vec<culprit_core::RefinementDecision> {
        self.refine_traced(snapshot, findings)
    }

    fn refine_traced(&self, snapshot: &Snapshot, findings: &mut Vec<Finding>) -> Vec<culprit_core::RefinementDecision> {
        self.refine(snapshot, findings);
        vec![culprit_core::RefinementDecision {
            rule: self.name().into(),
            finding: None,
            outcome: culprit_core::RefinementOutcome::RuleApplied,
            queries: Vec::new(),
            tables: Vec::new(),
        }]
    }
}

/// A built-in preparation step: a name and a function.
pub(crate) struct Step<F> {
    pub name: &'static str,
    pub run: F,
}

impl Prepare for Step<fn(&mut Snapshot, culprit_core::EngineAccess)> {
    fn name(&self) -> &str {
        self.name
    }

    fn prepare_in(&self, snapshot: &mut Snapshot, engine: culprit_core::EngineAccess) {
        (self.run)(snapshot, engine)
    }
}

struct PlanCatalogStep {
    name: &'static str,
    project: fn(culprit_core::ResolvedSnapshot<'_>) -> culprit_core::ResolveResult<Vec<Option<culprit_core::Plan>>>,
}

impl PlanCatalogStep {
    fn apply(snapshot: &mut Snapshot, plans: Vec<Option<culprit_core::Plan>>) {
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

    fn prepare_in(&self, snapshot: &mut Snapshot, _engine: culprit_core::EngineAccess) {
        let roster = culprit_core::builtin_roster();
        if let Ok(plans) = culprit_core::ResolvedSnapshot::resolve(snapshot, &roster).and_then(self.project) {
            Self::apply(snapshot, plans);
        }
    }

    fn prepare_in_roster(
        &self,
        snapshot: &mut Snapshot,
        engine: culprit_core::EngineAccess,
        roster: &culprit_core::Roster,
    ) -> culprit_core::Result<()> {
        let owner = roster.require(&engine.id())?;
        let admitted = culprit_core::ResolvedSnapshot::open(snapshot, roster, owner)?;
        let plans = (self.project)(admitted)?;
        Self::apply(snapshot, plans);
        Ok(())
    }
}

/// The built-in preparation steps, in the order they run.
fn preparation() -> Vec<Arc<dyn Prepare>> {
    let step = |name: &'static str, run: fn(&mut Snapshot, culprit_core::EngineAccess)| {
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
                    culprit_core::IndexState::Active
                });
                if i.maintained.is_none() {
                    i.maintained = match i.state {
                        Some(culprit_core::IndexState::Disabled) => Some(false),
                        Some(culprit_core::IndexState::Invalid) => None,
                        _ => Some(true),
                    };
                }
            }
        }),
        step("CTE writes named for their base table", |snapshot, engine| {
            if snapshot.workload.is_some() {
                culprit_core::sql::resolve_write_targets_for_grammar(snapshot, engine.grammar());
            }
        }),
        Arc::new(PlanCatalogStep {
            name: "plans captured before a column changed type",
            project: culprit_plans::insights::mark_snapshot_in,
        }),
        Arc::new(PlanCatalogStep {
            name: "MySQL's possible keys named with their columns",
            project: culprit_plans::insights::mark_snapshot_keys_in,
        }),
        step("plan operators marked with their index's kind", |snapshot, _| {
            culprit_plans::insights::mark_snapshot_index_kinds(snapshot)
        }),
        step("health counters graded only on the evidence", |snapshot, access| {
            crate::pressure::grade_on_evidence_in(snapshot, access)
        }),
        step("MariaDB's lock time unknown where it counts the whole run", |snapshot, engine| {
            lock_time_that_counts_the_run(snapshot, engine)
        }),
        step("a scan's filter judged by what its runs measured", crate::indexes::mark_measured_kept),
    ]
}

/// A workload is graded on its own period fields; this checks what they add up to. One that doesn't isolate this
/// database, or that names another, is left unassessed; a length nobody can stand behind (bounds the wrong way round, or
/// a window whose bounds and length disagree) is unknown, not a rate's denominator.
fn measurement_context(snapshot: &mut Snapshot) {
    use culprit_core::MeasurementScope;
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
            message: culprit_core::LocalizedText::raw(message),
            table: None,
        });
        return;
    }
    if let Some(workload) = &mut snapshot.workload {
        workload.window_hours = context.period.hours().unwrap_or(0.0);
    }
}

/// With the slow query log writing to a table, MariaDB reports a logged statement's whole run as its lock time
/// ([`crate::signals::lock_time_counts_the_run`]): 49,963.3 ms of lock in a run of 49,963.9 ms. The real lock time isn't
/// kept, so it is unknown (`None`, and no lock wait), never read as waiting by any check (what a heavy query waited
/// on, how long reads waited on writes). The slow log's own total of lock time is made of such runs too. A note says so.
fn lock_time_that_counts_the_run(snapshot: &mut Snapshot, engine: culprit_core::EngineAccess) {
    let Some(workload) = snapshot.workload.as_ref() else { return };
    let logged_runs = workload.kind() == Some(culprit_core::WorkloadKind::SlowLog);
    let inflated: Vec<String> = workload
        .queries
        .iter()
        .filter(|q| crate::signals::lock_time_counts_the_run_in(snapshot, q, engine))
        .filter(|q| q.observed_wait_ms(culprit_core::telemetry::WaitClass::Lock).is_some())
        .map(|q| q.id.clone())
        .collect();
    if inflated.is_empty() {
        return;
    }
    if let Some(workload) = snapshot.workload.as_mut() {
        for q in workload.queries.iter_mut().filter(|q| inflated.contains(&q.id)) {
            q.invalidate_wait_class(culprit_core::telemetry::WaitClass::Lock);
        }
    }
    if logged_runs {
        snapshot.waits.retain(|w| culprit_core::waits::known_category_key(&w.category) != Some("lock"));
    }
    snapshot.notes.push(CollectorNote {
        collector: "workload".into(),
        message: culprit_core::LocalizedText::raw(t!(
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
    checks: Vec<Arc<dyn Check>>,
    refine: Vec<Arc<dyn Refine>>,
    extensions: Vec<culprit_core::AnalysisExtension>,
}

impl Pipeline {
    /// Culprit's own steps, checks and rules.
    pub fn builtin() -> Self {
        Pipeline {
            prepare: preparation(),
            checks: crate::all().into_iter().map(Arc::from).collect(),
            refine: crate::refine::rules(),
            extensions: Vec::new(),
        }
    }

    #[cfg(test)]
    pub(crate) fn without_checks(mut self) -> Self {
        self.checks.clear();
        self
    }

    /// Adds a check after the built-in ones. A check whose id is already taken is ignored, so a plug-in can't replace
    /// a built-in check's findings.
    pub fn with_check(self, check: Arc<dyn Check>) -> Self {
        self.with_check_in(check, culprit_core::CheckEngines::Saved)
    }

    pub(crate) fn with_check_in(mut self, check: Arc<dyn Check>, engines: culprit_core::CheckEngines<'_>) -> Self {
        let id = check.info_in(engines).id;
        if !self.checks.iter().any(|c| c.info_in(engines).id == id) {
            self.extensions.push(culprit_core::AnalysisExtension {
                stage: culprit_core::AnalysisStage::Check,
                id,
                version: check.version().map(str::to_string),
            });
            self.checks.push(check);
        }
        self
    }

    /// Adds a preparation step after the built-in ones.
    pub fn with_prepare(mut self, step: Arc<dyn Prepare>) -> Self {
        self.extensions.push(culprit_core::AnalysisExtension {
            stage: culprit_core::AnalysisStage::Prepare,
            id: step.name().into(),
            version: step.version().map(str::to_string),
        });
        self.prepare.push(step);
        self
    }

    /// Adds a rule after the built-in ones, before ranking.
    pub fn with_refine(mut self, rule: Arc<dyn Refine>) -> Self {
        self.extensions.push(culprit_core::AnalysisExtension {
            stage: culprit_core::AnalysisStage::Refine,
            id: rule.name().into(),
            version: rule.version().map(str::to_string),
        });
        self.refine.push(rule);
        self
    }

    /// Every check, in run order.
    pub fn checks(&self) -> &[Arc<dyn Check>] {
        &self.checks
    }

    /// Prepare, detect, refine, rank and summarize.
    pub fn run(&self, snapshot: Snapshot) -> Report {
        let engine = culprit_core::EngineAccess::for_legacy_entry(snapshot.server.engine);
        self.run_in(snapshot, engine, culprit_core::CheckEngines::Saved)
            .expect("legacy analysis has no admission to invalidate")
    }

    pub fn run_admitted(
        &self,
        snapshot: Snapshot,
        roster: &culprit_core::Roster,
        engine: culprit_core::ResolvedEngine,
    ) -> culprit_core::Result<Report> {
        let engine = culprit_core::ResolvedSnapshot::open(&snapshot, roster, engine)?.engine();
        self.run_in(
            snapshot,
            culprit_core::EngineAccess::admitted(engine),
            culprit_core::CheckEngines::Admitted(roster),
        )
    }

    pub(crate) fn analyze_admitted(
        snapshot: Snapshot,
        extra: &[Arc<dyn Check>],
        roster: &culprit_core::Roster,
        engine: culprit_core::ResolvedEngine,
    ) -> culprit_core::Result<Report> {
        let engine = culprit_core::ResolvedSnapshot::open(&snapshot, roster, engine)?.engine();
        let engines = culprit_core::CheckEngines::Admitted(roster);
        let pipeline =
            extra.iter().fold(Self::builtin(), |pipeline, check| pipeline.with_check_in(check.clone(), engines));
        pipeline.run_in(snapshot, culprit_core::EngineAccess::admitted(engine), engines)
    }

    fn run_in(
        &self,
        mut snapshot: Snapshot,
        mut engine: culprit_core::EngineAccess,
        engines: culprit_core::CheckEngines<'_>,
    ) -> culprit_core::Result<Report> {
        let roster = engines.roster();
        let evidence = Some(culprit_core::ReportEvidence {
            input: Box::new(snapshot.clone()),
            collected: None,
            recorded_changes: Vec::new(),
        });
        let check_ids = || self.checks.iter().map(|c| c.info_in(engines).id).collect();
        let mut provenance = culprit_core::AnalysisProvenance {
            analyzer: culprit_core::ComponentVersion::package(
                "culprit-checks",
                env!("CARGO_PKG_VERSION"),
                option_env!("CULPRIT_BUILD_REVISION").or(option_env!("GITHUB_SHA")),
            ),
            pipeline: culprit_core::PipelineProvenance {
                prepare: self.prepare.iter().map(|s| s.name().into()).collect(),
                checks: if roster.is_none() { check_ids() } else { Vec::new() },
                refine: self.refine.iter().map(|r| r.name().into()).collect(),
            },
            extensions: self.extensions.clone(),
            origin: culprit_core::AnalysisOrigin::Snapshot,
            collection: None,
            previous_analyzer: None,
            baselines: snapshot.baseline_references_for(engine.id()),
        };
        for step in &self.prepare {
            match roster {
                Some(roster) => step.prepare_in_roster(&mut snapshot, engine, roster)?,
                None => step.prepare_in(&mut snapshot, engine),
            }
            engine.after_prepare(snapshot.server.engine)?;
            if let Some(roster) = roster {
                roster.admit_value(&snapshot)?;
            }
        }
        if roster.is_some() {
            provenance.pipeline.checks = check_ids();
        }
        let provenance = Some(provenance);
        let operational = operational_reports::explain(&mut snapshot, engine);
        let mut findings = Vec::new();
        let mut locked = Vec::new();
        let mut assessments = Vec::new();
        for check in &self.checks {
            let info = engines.restrict(check.info_in(engines));
            if !info.engines.contains(&snapshot.server.engine) {
                continue;
            }
            let missing = crate::missing_for(&info, &snapshot.server);
            let mut assessment = culprit_core::CheckAssessment {
                check: info.id.clone(),
                title: info.title.clone(),
                status: culprit_core::CheckStatus::Assessed,
                reason: None,
                assessed_queries: Vec::new(),
            };
            if !missing.is_empty() {
                assessment.status = culprit_core::CheckStatus::Unavailable;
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
            use culprit_core::{CheckEvidence, CheckStatus};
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
            let emitted = check.run_in(&snapshot, engine, engines.plans());
            if let Some(roster) = roster {
                roster.admit_value(&emitted)?;
            }
            findings.extend(emitted);
        }
        let mut refinement = Vec::new();
        for rule in &self.refine {
            let decisions = rule.refine_traced_in(&snapshot, &mut findings, engine, engines);
            if let Some(roster) = roster {
                roster.admit_value(&(&findings, &decisions))?;
            }
            refinement.extend(decisions);
        }
        for f in &mut findings {
            f.actionability = if f.inactive {
                culprit_core::Actionability::History
            } else if f.actionability == culprit_core::Actionability::OptionalImprovement {
                if f.severity == culprit_core::Severity::Low {
                    culprit_core::Actionability::OptionalImprovement
                } else {
                    culprit_core::Actionability::NeedsAttention
                }
            } else {
                f.actionability
            };
        }
        rank(&mut findings);
        crate::pressure::grade_findings(&mut snapshot, &findings);
        let summary = crate::summary::summarize_in(&snapshot, &findings, engine);
        match engines {
            culprit_core::CheckEngines::Admitted(_) => {
                crate::views::plan_advice::annotate_admitted_plans(&mut snapshot, engine, engines.plans())?
            }
            _ => crate::annotate_plans(&mut snapshot),
        }
        for assessment in &mut assessments {
            if findings.iter().any(|f| f.check == assessment.check) {
                assessment.status = culprit_core::CheckStatus::Findings;
            }
        }
        if let Some(roster) = roster {
            // Callback output has already been checked. Validate the derived operational projection independently.
            roster.admit_value(&operational)?;
        }
        Ok(Report { operational, snapshot, findings, locked, summary, assessments, refinement, provenance, evidence })
    }
}

fn explained_native_failures(snapshot: &mut Snapshot) -> Option<culprit_core::RetainedFailureReport> {
    let captured = snapshot.native_failures_fact()?;
    let source_id = crate::views::native_failures::primary_source(captured)?.to_string();
    let source = snapshot.sources.iter().find(|source| source.source == source_id);
    let result = crate::native_failures::explain(captured, source);
    if result.is_err() && captured.engine() != snapshot.server.engine {
        return None;
    }
    admit_explanation(snapshot, source_id, culprit_core::message!("view.native_failures.invalid_capture"), result)
}

fn explained_request_memory(snapshot: &mut Snapshot) -> Option<culprit_core::MemoryParticipantsReport> {
    let captured = snapshot.pressure.as_ref()?.request_memory.as_ref()?;
    let source = snapshot.sources.iter().find(|source| source.source == captured.source);
    let result = if captured.is_valid()
        && captured.observations.iter().all(|row| row.fits_database_capture(&snapshot.server.database))
    {
        let rows: Vec<_> = captured.observations.iter().collect();
        crate::request_memory::explain(
            crate::request_memory::RequestMemoryEvidence { context: &captured.context, observations: &rows },
            source,
        )
    } else {
        Err(culprit_core::Error::invalid(culprit_core::t!("view.request_memory.invalid_capture")))
    };
    let source_id = captured.source.clone();
    mssql::admit_explanation(snapshot, source_id, culprit_core::message!("view.request_memory.invalid_capture"), result)
}

pub(crate) fn admit_explanation<R>(
    snapshot: &mut Snapshot,
    source_id: String,
    message: culprit_core::i18n::Message,
    explained: culprit_core::Result<R>,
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
    findings.sort_by(|a, b| {
        a.actionability
            .cmp(&b.actionability)
            .then(a.inactive.cmp(&b.inactive))
            .then(b.severity.cmp(&a.severity))
            .then(b.impact.score.total_cmp(&a.impact.score))
    });
}

#[cfg(test)]
mod owner_output_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use culprit_core::{Capability, WaitStat};

    fn compilation_snapshot() -> Snapshot {
        use culprit_core::{CompilationMemory, ResetMarker, SourceOutcome, SourceState, telemetry::*};
        let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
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
        culprit_core::facts::mssql::set_query_compilation(
            &mut snapshot,
            Some(CompilationSnapshot {
                context: None,
                source: source.into(),
                observed_from: "2026-11-13T10:00:00Z".into(),
                observed_until: "2026-11-13T10:00:01Z".into(),
                observations: vec![culprit_core::Observation::sample(
                    source,
                    native.key().unwrap(),
                    culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::MssqlQueryCompilation(Box::new(native)),
                    )),
                )],
            }),
        );
        snapshot.sources.push(SourceOutcome {
            source: source.into(),
            state: SourceState::Collected,
            reason: Some(culprit_core::LocalizedText::raw("independently retained database compilation totals")),
        });
        snapshot
    }

    #[test]
    fn compilation_replay_uses_the_same_pure_report_and_keeps_native_lifetimes_outside_read_bounds() {
        use culprit_core::telemetry::ObservationBounds;
        let snapshot = compilation_snapshot();
        let native = culprit_core::facts::mssql::query_compilation(&snapshot).unwrap();
        let source = snapshot.sources.iter().find(|source| source.source == native.source).unwrap();
        assert!(native.is_valid());
        let point = ObservationBounds::new(&native.observed_from, &native.observed_until).unwrap();
        let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
            culprit_core::facts::MssqlFact::MssqlQueryCompilation(compilation),
        )) = &native.observations[0].body
        else {
            panic!()
        };
        assert!(!point.contains(&compilation.first_compile_at().unwrap()));
        assert!(!point.contains(&compilation.last_compile_at));
        let rows = native.observations.iter().collect::<Vec<_>>();
        let expected = crate::compilation::explain(crate::compilation::CompilationEvidence {
            context: native.context.as_ref(),
            observations: &rows,
            source: Some(source),
            definitions: None,
        })
        .unwrap();
        let original = native.clone();
        let report = {
            let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert_eq!(
            serde_json::to_value(report.query_compilation.as_ref().unwrap()).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        assert_eq!(culprit_core::facts::mssql::query_compilation(&report.snapshot), Some(&original));
        let entry = &report.query_compilation.as_ref().unwrap().entries[0];
        assert!(
            entry.metrics.iter().any(|metric| metric.is("view.compilation.metric.count")
                && metric.text.as_deref() == Some("9007199254740993"))
        );
        assert!(entry.metrics.iter().any(|metric| metric.is("common.metric.compile_memory_last") && metric.text.as_deref() == Some("0 KiB")));
    }

    #[test]
    fn a_validated_empty_compilation_point_does_not_rewrite_collected_global_totals() {
        use culprit_core::SourceState;
        let mut snapshot = compilation_snapshot();
        culprit_core::facts::mssql::query_compilation_mut(&mut snapshot).unwrap().observations.clear();
        let native = culprit_core::facts::mssql::query_compilation(&snapshot).cloned().unwrap();
        let original_source = snapshot.sources.iter().find(|source| source.source == native.source).cloned().unwrap();
        let report = {
            let snapshot = snapshot;
            let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let explanation = report.query_compilation.as_ref().unwrap();
        assert_eq!(explanation.source_state, Some(SourceState::Empty));
        assert!(explanation.entries.is_empty());
        assert_eq!(explanation.source_reason.as_deref(), original_source.reason_text());
        assert_eq!(
            report.snapshot.sources.iter().find(|source| source.source == native.source),
            Some(&original_source)
        );
        assert_eq!(culprit_core::facts::mssql::query_compilation(&report.snapshot), Some(&native));
    }

    #[test]
    fn partial_unavailable_and_unknown_compilation_visibility_are_not_upgraded_by_replay() {
        use culprit_core::SourceState;
        for (state, empty) in [
            (Some(SourceState::Partial), false),
            (Some(SourceState::Partial), true),
            (Some(SourceState::Unavailable), true),
            (None, false),
        ] {
            let mut snapshot = compilation_snapshot();
            let native = culprit_core::facts::mssql::query_compilation_mut(&mut snapshot).unwrap();
            if empty {
                native.observations.clear();
            }
            let source_name = native.source.clone();
            if let Some(state) = state {
                snapshot.sources.iter_mut().find(|source| source.source == source_name).unwrap().state = state;
            } else {
                snapshot.sources.retain(|source| source.source != source_name);
            }
            let original = culprit_core::facts::mssql::query_compilation(&snapshot).cloned();
            let report = {
                let snapshot = snapshot;
                let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            };
            let explanation = report.query_compilation.as_ref().unwrap();
            assert_eq!(explanation.source_state, state);
            assert_eq!(explanation.entries.is_empty(), empty);
            assert_eq!(
                report.snapshot.sources.iter().find(|source| source.source == source_name).map(|source| source.state),
                state
            );
            assert_eq!(culprit_core::facts::mssql::query_compilation(&report.snapshot), original.as_ref());
        }
    }

    #[test]
    fn admitted_prepare_checks_the_root_and_new_evidence_before_the_next_step() {
        use culprit_core::{Engine, ErrorCode, Roster};
        use std::sync::atomic::{AtomicBool, Ordering};

        struct SetPlanOwner {
            plan_owner: Engine,
            replace_root: bool,
        }

        impl Prepare for SetPlanOwner {
            fn name(&self) -> &str {
                "set plan owner"
            }

            fn prepare_in(&self, snapshot: &mut Snapshot, _: culprit_core::EngineAccess) {
                if self.replace_root {
                    snapshot.server.engine = Engine::Postgres;
                }
                snapshot.workload.as_mut().unwrap().queries[0].plan.as_mut().unwrap().engine = self.plan_owner;
            }
        }

        struct Observe(Arc<AtomicBool>);

        impl Prepare for Observe {
            fn name(&self) -> &str {
                "observe prepared snapshot"
            }

            fn prepare_in(&self, _: &mut Snapshot, _: culprit_core::EngineAccess) {
                self.0.store(true, Ordering::Relaxed);
            }
        }

        let snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/sqlite-demo.json")).unwrap();
        let roster = Roster::new([Engine::Sqlite]).unwrap();
        let owner = roster.require(&Engine::Sqlite).unwrap();
        for (plan_owner, replace_root) in [(Engine::Mysql, false), (Engine::Mysql, true), (Engine::Sqlite, false)] {
            let ran = Arc::new(AtomicBool::new(false));
            let mut pipeline = Pipeline::builtin().without_checks();
            pipeline.prepare.clear();
            let pipeline = pipeline
                .with_prepare(Arc::new(SetPlanOwner { plan_owner, replace_root }))
                .with_prepare(Arc::new(Observe(ran.clone())));
            let result = pipeline.run_admitted(snapshot.clone(), &roster, owner);
            if plan_owner == Engine::Sqlite {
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
        use culprit_core::{SourceState, telemetry::*};
        for defect in ["clock", "duplicate", "native-key"] {
            let mut snapshot = compilation_snapshot();
            let native = culprit_core::facts::mssql::query_compilation_mut(&mut snapshot).unwrap();
            match defect {
                "clock" => native.observed_until = "2026-11-13T09:59:59Z".into(),
                "duplicate" => {
                    let mut repeated = native.observations[0].clone();
                    let culprit_core::ObservationBody::Engine(culprit_core::facts::EngineFact::Mssql(
                        culprit_core::facts::MssqlFact::MssqlQueryCompilation(compilation),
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
                let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
                let owner = roster.require(&snapshot.server.engine).unwrap();
                crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
            };
            assert!(report.query_compilation.is_none(), "{defect}");
            assert_eq!(culprit_core::facts::mssql::query_compilation(&report.snapshot), Some(&original), "{defect}");
            let failed = report.snapshot.sources.iter().find(|source| source.source == original.source).unwrap();
            assert_eq!(failed.state, SourceState::Unavailable);
            assert_eq!(failed.reason_text(), Some(t!("view.compilation.invalid").as_str()));
            assert!(report.snapshot.notes.iter().any(|note| note.collector == original.source));
        }
    }

    #[test]
    fn task_space_replay_keeps_empty_custom_source_coverage_and_withholds_invalid_clocks() {
        use culprit_core::{SourceOutcome, SourceState, telemetry::TaskSpaceSnapshot};
        let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
        let source = "embedded.task-observations";
        let capture = TaskSpaceSnapshot {
            source: source.into(),
            observed_from: "2026-11-13T10:00:00Z".into(),
            observed_until: "2026-11-13T10:00:01Z".into(),
            observations: Vec::new(),
        };
        culprit_core::facts::mssql::set_task_space(&mut snapshot, Some(capture.clone()));
        snapshot.sources.push(SourceOutcome {
            source: source.into(),
            state: SourceState::Empty,
            reason: Some(culprit_core::LocalizedText::raw("native task read was empty")),
        });
        let report = {
            let snapshot = snapshot.clone();
            let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let explanation = report.task_space.as_ref().unwrap();
        assert_eq!(explanation.source_state, Some(SourceState::Empty));
        assert_eq!(explanation.source_reason.as_deref(), Some("native task read was empty"));
        assert!(explanation.entries.is_empty());
        assert_eq!(culprit_core::facts::mssql::task_space(&report.snapshot), Some(&capture));

        culprit_core::facts::mssql::task_space_mut(&mut snapshot).unwrap().observed_until =
            "2026-11-13T09:59:59Z".into();
        let report = {
            let snapshot = snapshot;
            let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(report.task_space.is_none());
        let unavailable = report.snapshot.sources.iter().find(|outcome| outcome.source == source).unwrap();
        assert_eq!(unavailable.state, SourceState::Unavailable);
        assert_eq!(unavailable.reason_text(), Some(t!("view.task_space.invalid_capture").as_str()));
        assert!(
            culprit_core::facts::mssql::task_space(&report.snapshot).is_some(),
            "invalid native input remains available"
        );
        assert!(report.snapshot.notes.iter().any(|note| note.collector == source));
    }

    #[test]
    fn preparation_preserves_worker_io_totals_above_or_below_statement_elapsed_time() {
        let original: Snapshot = serde_json::from_str(include_str!("../../../fixtures/postgres-demo.json")).unwrap();
        for engine in culprit_core::builtin_roster().engines().map(culprit_core::ResolvedEngine::id) {
            for ratio in [0.5, 2.0] {
                let mut s = original.clone();
                s.server.engine = engine;
                s.server.capabilities.push(Capability::WaitStats);
                s.notes.clear();
                let total = s.workload.as_ref().unwrap().total_time_ms;
                s.waits = vec![WaitStat {
                    mechanism: None,
                    category: "IO".into(),
                    wait_type: None,
                    wait_ms: total * ratio,
                    tasks: None,
                }];
                for step in preparation() {
                    let engine = culprit_core::builtin_roster().resolve(&s.server.engine).unwrap();
                    step.prepare_in(&mut s, culprit_core::EngineAccess::admitted(engine));
                }
                assert_eq!(s.waits.len(), 1, "{engine:?}, ratio={ratio}");
                assert_eq!(s.waits[0].wait_ms, total * ratio);
                assert!(s.server.has(Capability::WaitStats));
                assert!(s.waits.iter().all(|wait| wait.category != "Other"));
            }
        }
    }

    #[test]
    fn page_wait_replay_preserves_native_coverage_and_withholds_invalid_capture_explanations() {
        use culprit_core::{SourceOutcome, SourceState, telemetry::PageWaitSnapshot};
        let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
        let source = "embedded.page-observations";
        let capture = PageWaitSnapshot {
            source: source.into(),
            observed_from: "2026-11-13T10:00:00Z".into(),
            observed_until: "2026-11-13T10:00:01Z".into(),
            observations: Vec::new(),
        };
        culprit_core::facts::mssql::set_page_waits(&mut snapshot, Some(capture.clone()));
        snapshot.sources.push(SourceOutcome {
            source: source.into(),
            state: SourceState::Partial,
            reason: Some(culprit_core::LocalizedText::raw("bounded coordinator observations")),
        });
        let report = {
            let snapshot = snapshot.clone();
            let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        let explanation = report.page_waits.as_ref().unwrap();
        assert_eq!(explanation.source_state, Some(SourceState::Partial));
        assert_eq!(explanation.source_reason.as_deref(), Some("bounded coordinator observations"));
        assert!(explanation.entries.is_empty());
        assert_eq!(culprit_core::facts::mssql::page_waits(&report.snapshot), Some(&capture));

        culprit_core::facts::mssql::page_waits_mut(&mut snapshot).unwrap().observed_until =
            "2026-11-13T09:59:59Z".into();
        let report = {
            let snapshot = snapshot;
            let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(report.page_waits.is_none());
        let unavailable = report.snapshot.sources.iter().find(|outcome| outcome.source == source).unwrap();
        assert_eq!(unavailable.state, SourceState::Unavailable);
        assert_eq!(unavailable.reason_text(), Some(t!("view.page_waits.invalid_capture").as_str()));
        assert!(report.snapshot.notes.iter().any(|note| note.collector == source));
        assert!(
            culprit_core::facts::mssql::page_waits(&report.snapshot).is_some(),
            "invalid input remains available for diagnosis"
        );
    }

    #[test]
    fn database_reports_reject_conflicting_claimed_membership_but_keep_unowned_native_context() {
        use culprit_core::{SourceOutcome, SourceState, WaitResourceKind, telemetry::*};
        let mut snapshot: Snapshot = serde_json::from_str(include_str!("../../../fixtures/mssql-demo.json")).unwrap();
        let mut grant = crate::views::request_memory::tests::observation("61", ExecutionGrantState::Granted);
        crate::views::request_memory::tests::associated(&mut grant);
        grant.request.as_mut().unwrap().database = Some(snapshot.server.database.clone());
        snapshot.pressure.get_or_insert_default().request_memory = Some(RequestMemorySnapshot {
            context: NativeReadContext {
                target: culprit_core::DatabaseIdentity::server(
                    snapshot.server.engine,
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
        let mut page = crate::views::page_waits::tests::observation("61", WaitResourceKind::MemoryPage);
        page.request.database = Some(snapshot.server.database.clone());
        culprit_core::facts::mssql::set_page_waits(
            &mut snapshot,
            Some(PageWaitSnapshot {
                source: page.source.clone(),
                observed_from: page.observed_from.clone(),
                observed_until: page.observed_until.clone(),
                observations: vec![page.clone()],
            }),
        );
        for source in [&grant.source, &page.source] {
            snapshot.sources.push(SourceOutcome { source: source.clone(), state: SourceState::Partial, reason: None });
        }
        let valid = {
            let snapshot = snapshot.clone();
            let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(valid.request_memory.is_some() && valid.page_waits.is_some());

        let mut foreign = snapshot.clone();
        foreign.pressure.as_mut().unwrap().request_memory.as_mut().unwrap().observations[0]
            .request
            .as_mut()
            .unwrap()
            .database = Some("foreign-database-canary".into());
        culprit_core::facts::mssql::page_waits_mut(&mut foreign).unwrap().observations[0].request.database =
            Some("foreign-database-canary".into());
        let rejected = {
            let snapshot = foreign;
            let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(rejected.request_memory.is_none() && rejected.page_waits.is_none());
        for source in [&grant.source, &page.source] {
            assert_eq!(
                rejected.snapshot.sources.iter().find(|outcome| &outcome.source == source).unwrap().state,
                SourceState::Unavailable
            );
        }
        assert_eq!(
            culprit_core::facts::mssql::page_waits(&rejected.snapshot).unwrap().observations[0]
                .request
                .database
                .as_deref(),
            Some("foreign-database-canary")
        );

        let grant = &mut snapshot.pressure.as_mut().unwrap().request_memory.as_mut().unwrap().observations[0];
        grant.request = None;
        grant.scope = None;
        grant.request_association = RequestGrantAssociation::InsufficientEvidence;
        grant.statement_relationship = GrantStatementRelationship::Unresolved;
        let page = &mut culprit_core::facts::mssql::page_waits_mut(&mut snapshot).unwrap().observations[0];
        page.request.scope = ActivityScopeBasis::OtherDatabase;
        page.request.database = Some("foreign-database-canary".into());
        page.target = None;
        page.statement_identity = None;
        page.plan_identity = None;
        page.resolution = PageWaitResolution::OutsideDatabase;
        let unowned = {
            let snapshot = snapshot;
            let roster = culprit_core::Roster::new([snapshot.server.engine]).unwrap();
            let owner = roster.require(&snapshot.server.engine).unwrap();
            crate::analyze_admitted(snapshot, &[], &roster, owner).unwrap()
        };
        assert!(unowned.request_memory.is_some() && unowned.page_waits.is_some());
        assert_eq!(unowned.page_waits.as_ref().unwrap().entries.len(), 1);
    }
}
