//! Measured statement planning work. Aggregate event counts establish neither plan reuse nor a recompile cause.

use super::*;
use crate::Workload;
use crate::analysis::checks::pressure::kit::{self, ScanEvidence};
use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Scan, Tense, Verdict, Wording, Words,
    evidence::{RateBasis, Requirement, query_stopped},
};
use culprit_model::{
    CheckId, Engine, EngineRefusal, Result, ServerInfo,
    finding::{Actionability, ElapsedTimeExplanation, FindingFacts},
};
use std::sync::LazyLock;

const ID: &str = "planning-time";
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Queries);
    declaration.applicability =
        Applicability::Where(|engine| engine.spec().check_support().large_rows_or_log_or_planning);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration.requires = &[Requirement::Observed(|scan| {
        kit::assesses_all(scan, Some(crate::source_id::QUERY_COSTS), |query| {
            query.costs.as_ref().and_then(|costs| costs.plan_ms).is_some_and(|ms| ms.is_finite() && ms >= 0.0)
        })
    })];
    declaration
});

pub(crate) struct PlanningTimeDiagnosis<'e> {
    pub snapshot: &'e kit::ScanEvidence<&'e Snapshot>,
    /// Compilation memory qualified by the native workload owner, keyed to original query position.
    pub memory: Option<&'e ScanEvidence<BTreeMap<usize, crate::CompilationMemory>>>,
}

impl<'e> Diagnosis for PlanningTimeDiagnosis<'e> {
    type Case<'s> = PlanningTime<'e>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let snapshot = *self.snapshot.open(scan)?;
        let memory = self.memory.map(|evidence| evidence.open(scan)).transpose()?;
        let Some(workload) = snapshot.workload.as_ref() else {
            return if memory.is_none_or(BTreeMap::is_empty) {
                Ok(Vec::new())
            } else {
                Err(EngineRefusal::InvalidSource.into())
            };
        };
        if memory.is_some_and(|memory| memory.keys().any(|position| *position >= workload.queries.len())) {
            return Err(EngineRefusal::InvalidSource.into());
        }
        let complete = kit::complete_workload(workload, &snapshot.sources);
        let memory = |query: &QueryStat| {
            let position = workload.queries.iter().position(|row| std::ptr::eq(row, query))?;
            memory?.get(&position).copied()
        };
        Ok(cases(
            workload,
            scan.server(),
            scan.engine(),
            app_queries_in(snapshot, EngineAccess::admitted(scan.engine())),
            memory,
            |query| query_stopped(workload, query, complete).is_some(),
        )
        .into_iter()
        .map(decision)
        .collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, _: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case)
    }
}

culprit_check_kit::diagnose!(PlanningTimeDiagnosis<'_>);

pub fn planning_time_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.planning_time.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.large_rows_or_log_or_planning),
        requires: vec![],
        description: t!("check.planning_time.info.description"),
    }
}

check!(
    PlanningTimeCheck: planning_time_info, select = roster,
    decide = planning_times, policy = admitted,
    render = planning_time_finding,
    case<'s> = PlanningTime<'s>,
    evidence = &[Evidence::Query(QueryMeasure::Planning)],
);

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
    step: crate::PlanningStep,
    investigation: PlanningInvestigation,
    severity: Severity,
    memory: Option<crate::CompilationMemory>,
}

#[derive(Clone, Copy)]
enum PlanningInvestigation {
    PreparationAndPlanChoice,
    StatementRecompileDirective,
    CompilationCauseUnknown,
}

fn planning_times(snapshot: &Snapshot, access: EngineAccess) -> Vec<PlanningTime<'_>> {
    let Some(workload) = snapshot.workload.as_ref() else {
        return Vec::new();
    };
    let engine = access.resolved();
    cases(
        workload,
        &snapshot.server,
        engine,
        app_queries_in(snapshot, access),
        |query| query.costs.as_ref().and_then(|costs| costs.compile_history.as_ref()?.memory),
        |query| crate::analysis::all_stopped(snapshot, &[query]),
    )
}

fn cases<'s>(
    workload: &'s Workload,
    server: &ServerInfo,
    engine: Engine,
    queries: impl Iterator<Item = &'s QueryStat>,
    memory: impl Fn(&QueryStat) -> Option<crate::CompilationMemory>,
    stopped: impl Fn(&QueryStat) -> bool,
) -> Vec<PlanningTime<'s>> {
    let step = engine.spec().statement_metrics().planning;
    let mut cases: Vec<_> = queries
        .filter_map(|q| {
            let measured = comparable_planning_time(q)?;
            Some((q, measured.plan_ms, measured.events, measured.share))
        })
        .map(|(q, plan_ms, events, share)| {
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
                investigation: if step == crate::PlanningStep::Planning {
                    PlanningInvestigation::PreparationAndPlanChoice
                } else if let Some(directive) = engine.spec().compilation_recheck_directive()
                    && crate::sql::has_compilation_directive(&q.text, engine.grammar(), directive)
                {
                    PlanningInvestigation::StatementRecompileDirective
                } else {
                    PlanningInvestigation::CompilationCauseUnknown
                },
                severity,
                memory: memory(q),
            };
            (case, score_for_share(workload.statement_share(q).min(1.0)).max(base_score(severity)))
        })
        .collect();
    cases.sort_by(|a, b| b.1.total_cmp(&a.1));
    cases.truncate(5);
    cases.into_iter().map(|(case, _)| case).collect()
}

pub(crate) struct ComparablePlanningTime {
    plan_ms: f64,
    events: Option<f64>,
    share: f64,
}

/// The same measured-work bar keeps historical policy context from replacing a qualified runtime-impact case.
pub(crate) fn comparable_planning_time(query: &QueryStat) -> Option<ComparablePlanningTime> {
    let costs = query.costs.as_ref()?;
    let plan_ms = costs.plan_ms.filter(|ms| ms.is_finite() && *ms >= 5_000.0)?;
    if !query.total_time_ms.is_finite()
        || query.total_time_ms < 0.0
        || !query.executions.is_finite()
        || query.executions < 50.0
    {
        return None;
    }
    let share = plan_ms / (plan_ms + query.total_time_ms);
    let events = costs.plans.filter(|events| events.is_finite() && *events >= 0.0);
    (share >= 0.25).then_some(ComparablePlanningTime { plan_ms, events, share })
}

fn verdict(case: &PlanningTime<'_>) -> Verdict {
    Verdict {
        severity: case.severity,
        confidence: if case.step == crate::PlanningStep::Planning { Confidence::High } else { Confidence::Medium },
        actionability: Actionability::OptionalImprovement,
        category: Category::Queries,
    }
}

fn metrics(case: &PlanningTime<'_>) -> Vec<culprit_check_kit::MetricEvidence> {
    let planning = case.step == crate::PlanningStep::Planning;
    let mut metrics = vec![kit::number(key!("check.planning_time.metric.share"), case.share, Unit::Ratio)];
    if let Some(average) = case.average_ms {
        let key = if planning {
            key!("check.planning_time.metric.per_plan")
        } else {
            key!("check.planning_time.metric.per_compile")
        };
        metrics.push(kit::number(key, average, Unit::Ms));
    }
    if let Some(events) = case.events {
        let key = if planning {
            key!("check.planning_time.metric.plans")
        } else {
            key!("check.planning_time.metric.compiles")
        };
        metrics.push(kit::number(key, events, Unit::Count));
    }
    metrics.push(kit::number(key!("common.metric.runs"), case.q.executions, Unit::Count));
    if let Some(memory) = measured_memory(case) {
        for (key, kb) in [
            (key!("common.metric.compile_memory_average"), memory.average_kb),
            (key!("common.metric.compile_memory_last"), memory.last_kb),
            (key!("common.metric.compile_memory_maximum"), memory.maximum_kb),
        ] {
            if let Some(kb) = kb {
                metrics.push(kit::number(key, kb * 1024.0, Unit::Bytes));
            }
        }
    }
    metrics
}

fn measured_memory(case: &PlanningTime<'_>) -> Option<crate::CompilationMemory> {
    case.memory.filter(|memory| memory.is_valid() && memory.is_measured())
}

fn decision(case: PlanningTime<'_>) -> Decision<PlanningTime<'_>> {
    let q = case.q;
    let mut evidence = kit::statement_evidence(case.workload, q, case.severity);
    evidence.metrics = metrics(&case);
    let mut facts = FindingFacts { cause: Some(crate::FindingCause::PlanningOverhead), ..Default::default() };
    facts.advice.running_totals_explained = !case.workload.is_windowed();
    Decision {
        subject_key: q.id.clone(),
        subject: subject(SubjectKind::Query, &q.id),
        evidence,
        facts,
        rate_basis: RateBasis::ObservedTotal,
        tense: if case.stopped { Tense::Historical } else { Tense::Current },
        case,
    }
}

fn words(case: &PlanningTime<'_>) -> Words {
    let PlanningTime { q, plan_ms, share, step, workload, stopped, .. } = *case;
    let mut words = Words::default();
    let handle = query_handle(q);
    // PostgreSQL plans a statement, SQL Server compiles it: the messages' `select` words each.
    let work = match step {
        crate::PlanningStep::Planning => "plan",
        crate::PlanningStep::Compiling => "compile",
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
        .map(|key| crate::i18n::t(key.as_str(), &[]))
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
    if step == crate::PlanningStep::Compiling {
        words.caveats.push(t!("check.planning_time.caveat.query_store"));
    }
    words
}

fn planning_time_finding(_: &Snapshot, case: PlanningTime<'_>) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case);
    let last_seen = case.q.last_seen.clone();
    let mut finding = kit::legacy(&DECLARATION, decision(case), verdict, words);
    finding.last_seen = last_seen;
    finding
}

#[cfg(test)]
mod tests;
