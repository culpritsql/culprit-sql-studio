//! Measured planning work and the limited meaning of compilation context.

use std::collections::BTreeMap;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Scan, Tense, Verdict, Wording, Words,
    evidence::{RateBasis, Requirement, assesses_all_queries, complete_workload, query_stopped},
    recorded_waits::IntervalHistoryPolicy,
    statement_handle::Handle,
    workload_finding::{number, share_words, statement_evidence, workload_at_least, workload_ran_phrase},
};
use culprit_model::finding::{
    Actionability, Category, Confidence, ElapsedTimeExplanation, FindingCause, FindingFacts, Subject, SubjectKind,
};
use culprit_model::resources::CompilationMemory;
use culprit_model::workload::{QueryStat, Workload};
use culprit_model::{
    CheckId, Engine, EngineOwners, EngineRefusal, Fix, PlanningStep, Result, ServerInfo, Severity, Unit, format, key, t,
};

#[derive(Clone, Copy, EngineOwners)]
#[engine_owners(api = culprit_model)]
pub struct QueryPlanningInput {
    pub has_recompile_directive: bool,
    pub memory: Option<CompilationMemory>,
}

pub struct PlanningTimeDiagnosis {
    declaration: CheckDecl,
    queries: Contributed<BTreeMap<usize, QueryPlanningInput>>,
    handle: fn(&QueryStat) -> Handle,
    history: IntervalHistoryPolicy,
}

impl PlanningTimeDiagnosis {
    pub fn bind(
        id: CheckId,
        queries: Contributed<BTreeMap<usize, QueryPlanningInput>>,
        handle: fn(&QueryStat) -> Handle,
        history: IntervalHistoryPolicy,
    ) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Queries);
        declaration.applicability =
            Applicability::Where(|engine| engine.spec().check_support().large_rows_or_log_or_planning);
        declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
        declaration.requires = &[Requirement::Observed(|scan| {
            assesses_all_queries(scan, Some("query costs"), |query| {
                query.costs.as_ref().and_then(|costs| costs.plan_ms).is_some_and(|ms| ms.is_finite() && ms >= 0.0)
            })
        })];
        Self { declaration, queries, handle, history }
    }
}

impl Diagnosis for PlanningTimeDiagnosis {
    type Case<'s> = PlanningTime<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let queries = scan.contribution(&self.queries)?;
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else {
            return if queries.is_empty() { Ok(Vec::new()) } else { Err(EngineRefusal::InvalidSource.into()) };
        };
        let observed = queries
            .iter()
            .map(|(position, input)| {
                let query = workload.queries.get(*position).ok_or(EngineRefusal::InvalidSource)?;
                Ok((query, *input))
            })
            .collect::<Result<Vec<_>>>()?;
        let complete = complete_workload(workload, &fields.sources);
        Ok(cases(workload, scan.server(), scan.engine(), observed.into_iter(), |query| {
            query_stopped(workload, query, complete).is_some()
        })
        .into_iter()
        .map(decision)
        .collect())
    }

    fn verdict(&self, case: &PlanningTime<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &PlanningTime<'_>) -> Words {
        words((self.handle)(case.q), case, self.history)
    }
}

culprit_check_kit::diagnose!(PlanningTimeDiagnosis);

/// A statement that spends a quarter or more of its time, and five seconds or more in all, being planned.
pub struct PlanningTime<'s> {
    q: &'s QueryStat,
    workload: &'s Workload,
    stopped: bool,
    plan_ms: f64,
    events: Option<f64>,
    average_ms: Option<f64>,
    /// Planning time against planning and running together.
    share: f64,
    step: PlanningStep,
    investigation: PlanningInvestigation,
    severity: Severity,
    memory: Option<CompilationMemory>,
}

#[derive(Clone, Copy)]
enum PlanningInvestigation {
    PreparationAndPlanChoice,
    StatementRecompileDirective,
    CompilationCauseUnknown,
}

fn cases<'s>(
    workload: &'s Workload,
    server: &ServerInfo,
    engine: Engine,
    queries: impl Iterator<Item = (&'s QueryStat, QueryPlanningInput)>,
    stopped: impl Fn(&QueryStat) -> bool,
) -> Vec<PlanningTime<'s>> {
    let step = engine.spec().statement_metrics().planning;
    let mut cases: Vec<_> = queries
        .filter_map(|(q, input)| {
            let costs = q.costs.as_ref()?;
            let measured = comparable_planning_time(q.executions, q.total_time_ms, costs.plan_ms, costs.plans)?;
            Some((q, input, measured.plan_ms, measured.events, measured.share))
        })
        .map(|(q, input, plan_ms, events, share)| {
            let severity = if share >= 0.5 && workload_at_least(workload, server, engine.spec(), q, plan_ms, 60_000.0) {
                Severity::Medium
            } else {
                Severity::Low
            };
            let case = PlanningTime {
                q,
                workload,
                stopped: stopped(q),
                plan_ms,
                events,
                average_ms: events
                    .filter(|events| *events > 0.0)
                    .map(|events| plan_ms / events)
                    .filter(|average| average.is_finite()),
                share,
                step,
                investigation: if step == PlanningStep::Planning {
                    PlanningInvestigation::PreparationAndPlanChoice
                } else if input.has_recompile_directive {
                    PlanningInvestigation::StatementRecompileDirective
                } else {
                    PlanningInvestigation::CompilationCauseUnknown
                },
                severity,
                memory: input.memory,
            };
            (
                case,
                culprit_check_kit::share_score(workload.statement_share(q).min(1.0))
                    .max(culprit_check_kit::severity_score(severity)),
            )
        })
        .collect();
    cases.sort_by(|a, b| b.1.total_cmp(&a.1));
    cases.truncate(5);
    cases.into_iter().map(|(case, _)| case).collect()
}

pub struct ComparablePlanningTime {
    plan_ms: f64,
    events: Option<f64>,
    share: f64,
}

/// Share of combined planning and execution time, absent for missing or invalid work.
pub(crate) fn planning_share(plan_ms: f64, total_time_ms: f64) -> Option<f64> {
    let combined = plan_ms + total_time_ms;
    (combined > 0.0 && combined.is_finite() && plan_ms >= 0.0 && total_time_ms >= 0.0).then(|| plan_ms / combined)
}

/// The same measured-work bar keeps historical policy context from replacing a qualified runtime-impact case.
pub fn comparable_planning_time(
    executions: f64,
    total_time_ms: f64,
    plan_ms: Option<f64>,
    events: Option<f64>,
) -> Option<ComparablePlanningTime> {
    let plan_ms = plan_ms.filter(|ms| ms.is_finite() && *ms >= 5_000.0)?;
    if !total_time_ms.is_finite() || total_time_ms < 0.0 || !executions.is_finite() || executions < 50.0 {
        return None;
    }
    let share = planning_share(plan_ms, total_time_ms)?;
    let events = events.filter(|events| events.is_finite() && *events >= 0.0);
    (share >= 0.25).then_some(ComparablePlanningTime { plan_ms, events, share })
}

fn verdict(case: &PlanningTime<'_>) -> Verdict {
    Verdict {
        severity: case.severity,
        confidence: if case.step == PlanningStep::Planning { Confidence::High } else { Confidence::Medium },
        actionability: Actionability::OptionalImprovement,
        category: Category::Queries,
    }
}

fn metrics(case: &PlanningTime<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let planning = case.step == PlanningStep::Planning;
    let mut metrics = vec![number(key!("check.planning_time.metric.share"), case.share, Unit::Ratio)];
    if let Some(average) = case.average_ms {
        let key = if planning {
            key!("check.planning_time.metric.per_plan")
        } else {
            key!("check.planning_time.metric.per_compile")
        };
        metrics.push(number(key, average, Unit::Ms));
    }
    if let Some(events) = case.events {
        let key = if planning {
            key!("check.planning_time.metric.plans")
        } else {
            key!("check.planning_time.metric.compiles")
        };
        metrics.push(number(key, events, Unit::Count));
    }
    metrics.push(number(key!("common.metric.runs"), case.q.executions, Unit::Count));
    if let Some(memory) = measured_memory(case) {
        for (key, kb) in [
            (key!("common.metric.compile_memory_average"), memory.average_kb),
            (key!("common.metric.compile_memory_last"), memory.last_kb),
            (key!("common.metric.compile_memory_maximum"), memory.maximum_kb),
        ] {
            if let Some(kb) = kb {
                metrics.push(number(key, kb * 1024.0, Unit::Bytes));
            }
        }
    }
    metrics
}

fn measured_memory(case: &PlanningTime<'_>) -> Option<CompilationMemory> {
    case.memory.filter(|memory| memory.is_valid() && memory.is_measured())
}

fn decision(case: PlanningTime<'_>) -> Decision<PlanningTime<'_>> {
    let q = case.q;
    let mut evidence = statement_evidence(case.workload, q, case.severity);
    evidence.metrics = metrics(&case);
    let mut facts = FindingFacts { cause: Some(FindingCause::PlanningOverhead), ..Default::default() };
    facts.advice.running_totals_explained = !case.workload.is_windowed();
    Decision {
        subject_key: q.id.clone(),
        subject: Subject { kind: SubjectKind::Query, name: q.id.clone() },
        evidence,
        facts,
        rate_basis: RateBasis::ObservedTotal,
        tense: if case.stopped { Tense::Historical } else { Tense::Current },
        case,
    }
}

fn words(handle: Handle, case: &PlanningTime<'_>, history: IntervalHistoryPolicy) -> Words {
    let PlanningTime { q, plan_ms, share, step, workload, stopped, .. } = *case;
    let mut words = Words::default();
    let handle = handle.words();
    // PostgreSQL plans a statement, SQL Server compiles it: the messages' `select` words each.
    let work = match step {
        PlanningStep::Planning => "plan",
        PlanningStep::Compiling => "compile",
    };
    words.title = t!(
        "check.planning_time.title",
        work = work,
        tense = if stopped { "past" } else { "present" },
        share = share_words(share),
        handle = &handle
    );
    let mut summary = vec![t!(
        "check.planning_time.summary.measured",
        work = work,
        run = format::duration(q.mean_time_ms),
        share = share_words(share),
        plan_ms = format::duration(plan_ms),
        ran = workload_ran_phrase(Some(workload), q)
    )];
    if let Some(average) = case.average_ms {
        summary.push(t!("check.planning_time.summary.average", work = work, average = format::duration(average)));
    }
    if matches!(case.investigation, PlanningInvestigation::StatementRecompileDirective) {
        summary.push(t!("check.planning_time.summary.recompile_hint"));
    }
    words.summary = summary.join(" ");
    words.impact_label = t!("check.planning_time.impact", share = format::percent(share));
    words.metric_labels = metrics(case)
        .iter()
        .filter_map(|metric| metric.key.as_ref())
        .map(|key| culprit_model::i18n::t(key.as_str(), &[]))
        .collect();
    if measured_memory(case).is_some() {
        words.caveats.push(t!("check.planning_time.caveat.compile_memory"));
    }
    let advice = match case.investigation {
        PlanningInvestigation::PreparationAndPlanChoice => t!("check.planning_time.fix.planning"),
        PlanningInvestigation::StatementRecompileDirective => t!("check.planning_time.fix.recompile_hint"),
        PlanningInvestigation::CompilationCauseUnknown => t!("check.planning_time.fix.compilation_unknown"),
    };
    words.fix = Some(Fix { summary: advice, sql: None, cost: None });
    // Retained planning and execution totals must be compared over equivalent source intervals after a test.
    let now = t!(
        "check.planning_time.verify.now",
        plan_ms = format::duration(plan_ms),
        n = q.executions,
        runs = format::count(q.executions)
    );
    words.verify = vec![t!("check.planning_time.verify.comparison")];
    if !workload.is_windowed() {
        let source = workload.source_name();
        words.verify.insert(0, t!("check.planning_time.verify.between_scans", source = source, now = now));
    }
    words.caveats.push(t!("check.planning_time.caveat.event_counts"));
    if matches!(case.investigation, PlanningInvestigation::StatementRecompileDirective) {
        words.verify.push(t!("check.planning_time.verify.recompile_hint"));
    }
    if step == PlanningStep::Compiling
        && let Some(key) = history.planning_caveat_key
    {
        words.caveats.push(culprit_model::i18n::t(key, &[]));
    }
    words
}
