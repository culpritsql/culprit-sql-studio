//! The `big-result` check: Reads that send tens of thousands of rows to the application on every run, with an estimate in bytes from the plan's row width where the engine gives one.

use super::*;
use crate::checks::pressure::kit;
use crate::evidence::{QueryMeasure, Requirement as Evidence};
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Scan, Tense, Verdict, Wording, Words,
    evidence::{RateBasis, Requirement, query_stopped},
};
use culprit_model::{
    CheckId, Engine, Result, Roster, ServerInfo,
    finding::{Actionability, ElapsedTimeExplanation, FindingFacts},
    workload::Workload,
};
use std::sync::LazyLock;

const ID: &str = "big-result";
const ROWS: &str = key!("check.big_result.metric.rows_per_run");
const RUNS: &str = key!("common.metric.runs");
const BYTES: &str = key!("check.big_result.metric.bytes_per_run");
static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(CheckId::parse(ID).expect("a valid check id"), Category::Queries);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().query_plans_or_regression);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration.requires = &[Requirement::Observed(|scan| {
        kit::assesses_all(scan, None, |query| {
            query.rows_per_execution().is_some_and(|rows| rows.is_finite() && rows >= 0.0)
        })
    })];
    declaration
});

pub(crate) struct BigResultDiagnosis<'r> {
    pub roster: &'r Roster,
}

impl Diagnosis for BigResultDiagnosis<'_> {
    type Case<'s> = BigResult<'s>;
    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else {
            return Ok(Vec::new());
        };
        let complete = kit::complete_workload(workload, &fields.sources);
        let width = |query: &QueryStat| {
            query.costs.as_ref().and_then(|costs| costs.row_bytes).or_else(|| {
                let wire = culprit_core::Plan::new(query.plan.as_ref()?.clone()).ok()?;
                let view = culprit_core::engines::PlanView::resolve(&wire, self.roster).ok()?;
                plan_row_bytes(view.wire())
            })
        };
        Ok(cases(workload, scan.server(), scan.engine(), kit::app_queries(workload, scan.engine()), width, |q| {
            query_stopped(workload, q, complete).is_some()
        })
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

culprit_check_kit::diagnose!(BigResultDiagnosis<'_>);

pub fn big_result_info(engines: culprit_core::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: culprit_model::CheckId::parse(ID).expect("declared check ID"),
        title: t!("check.big_result.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.query_plans_or_regression),
        requires: vec![],
        description: t!("check.big_result.info.description"),
    }
}

check!(
    BigResultCheck: big_result_info, select = roster,
    decide = big_results, policy = plans,
    render = big_result_finding,
    case<'s> = BigResult<'s>,
    evidence = &[Evidence::Query(QueryMeasure::Rows)],
);

/// The rows a run of `q` sends, and their bytes where the plan's row width is known: "80K rows (≈ 11.4 MB)".
fn sends(rows: f64, width: Option<f64>) -> String {
    match width {
        Some(w) => {
            t!("check.big_result.sends_bytes", n = rows, rows = format::count(rows), bytes = format::bytes(w * rows))
        }
        None => t!("check.big_result.sends", n = rows, rows = format::count(rows)),
    }
}

/// A read that sends 10,000 rows or more to the application on every run.
pub struct BigResult<'s> {
    q: &'s QueryStat,
    workload: &'s Workload,
    stopped: bool,
    /// Rows a run.
    rows: f64,
    /// A row's bytes, measured or from the plan.
    width: Option<f64>,
    /// It copies a whole table out: an export, a dump or an ETL job, whose rows are the point.
    export: bool,
    severity: Severity,
}

fn big_results<'s>(
    snapshot: &'s Snapshot,
    access: EngineAccess,
    plans: culprit_core::CheckPlans<'_>,
) -> Vec<BigResult<'s>> {
    let Some(workload) = snapshot.workload.as_ref() else {
        return Vec::new();
    };
    let engine = access.resolved().expect("check access is admitted");
    let width = |query: &QueryStat| {
        query.costs.as_ref().and_then(|costs| costs.row_bytes).or_else(|| {
            let position = workload.queries.iter().position(|row| std::ptr::eq(row, query))?;
            let wire = snapshot.plan_at(position, culprit_core::WorkloadPlanSlot::Direct).ok()??;
            let view = plans.plan_view(&wire).ok()??;
            plan_row_bytes(view.wire())
        })
    };
    cases(workload, &snapshot.server, engine, app_queries_in(snapshot, access), width, |q| {
        crate::all_stopped(snapshot, &[q])
    })
}

fn cases<'s>(
    workload: &'s Workload,
    server: &ServerInfo,
    engine: Engine,
    queries: impl Iterator<Item = &'s QueryStat>,
    width: impl Fn(&QueryStat) -> Option<f64>,
    stopped: impl Fn(&QueryStat) -> bool,
) -> Vec<BigResult<'s>> {
    let mut cases: Vec<_> = queries
        .filter(|q| returns_rows(q) && q.executions >= 20.0)
        .filter_map(|q| {
            let rows = per_run(q.rows?, q.executions);
            (rows >= 10_000.0).then_some((q, rows))
        })
        .map(|(q, rows)| {
            let export = workload_export(Some(workload), q);
            let severity = if export {
                Severity::Low
            } else if rows >= 100_000.0
                || workload_at_least(workload, server, engine.spec(), q, q.rows.unwrap_or(0.0), 100_000_000.0)
            {
                Severity::Medium
            } else {
                Severity::Low
            };
            let case = BigResult { q, rows, width: width(q), export, severity, workload, stopped: stopped(q) };
            (case, score_for_share(workload.statement_share(q).min(1.0)).max(base_score(severity)))
        })
        .collect();
    cases.sort_by(|a, b| b.1.total_cmp(&a.1));
    cases.truncate(5);
    cases.into_iter().map(|(case, _)| case).collect()
}

fn verdict(case: &BigResult<'_>) -> Verdict {
    Verdict {
        severity: case.severity,
        confidence: if case.width.is_some() { Confidence::High } else { Confidence::Medium },
        actionability: Actionability::OptionalImprovement,
        category: Category::Queries,
    }
}

fn decision(case: BigResult<'_>) -> Decision<BigResult<'_>> {
    let q = case.q;
    let mut evidence = kit::statement_evidence(case.workload, q, case.severity);
    evidence.metrics = vec![kit::number(ROWS, case.rows, Unit::Rows), kit::number(RUNS, q.executions, Unit::Count)];
    if let Some(width) = case.width {
        evidence.metrics.push(kit::number(BYTES, width * case.rows, Unit::Bytes));
    }
    let mut facts = FindingFacts::default();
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

fn words(case: &BigResult<'_>) -> Words {
    let BigResult { q, rows, width, export, workload, stopped, .. } = *case;
    let mut words = Words::default();
    let handle = capitalize(&query_handle(q));
    let bytes = width.map(|w| w * rows);
    words.title = t!(
        "check.big_result.title",
        handle = &handle,
        tense = if stopped { "past" } else { "present" },
        sends = sends(rows, width)
    );
    let (each, runs, ran, all) = (
        format::count(rows),
        format::count(q.executions),
        workload_ran_phrase(Some(workload), q),
        format::count(q.rows.unwrap_or(0.0)),
    );
    words.summary = [
        match (bytes, width) {
            (Some(b), Some(w)) => t!(
                "check.big_result.summary.sends_bytes",
                n = rows,
                rows = each,
                bytes = format::bytes(b),
                width = format::bytes(w),
                runs_n = q.executions,
                runs = runs,
                ran = ran,
                total_n = q.rows.unwrap_or(0.0),
                total = all
            ),
            _ => t!(
                "check.big_result.summary.sends",
                n = rows,
                rows = each,
                runs_n = q.executions,
                runs = runs,
                ran = ran,
                total_n = q.rows.unwrap_or(0.0),
                total = all
            ),
        },
        if export {
            t!("check.big_result.summary.export", how_often = export_runs(workload, q.executions))
        } else {
            t!("check.big_result.summary.too_many")
        },
    ]
    .join(" ");
    words.impact_label = t!("check.big_result.impact", n = rows, rows = format::count(rows));
    words.metric_labels = vec![t!("check.big_result.metric.rows_per_run"), t!("common.metric.runs")];
    if width.is_some() {
        words.metric_labels.push(t!("check.big_result.metric.bytes_per_run"));
    }
    words.fix = Some(Fix {
        summary: if export { t!("check.big_result.fix.export") } else { t!("check.big_result.fix.return_used") },
        sql: None,
        cost: None,
    });
    // On a source of running totals, what two scans show of the rows it returns between them; else a later scan's
    // rows per run.
    let now = t!(
        "check.big_result.verify.now",
        n = q.rows.unwrap_or(0.0),
        rows = format::count(q.rows.unwrap_or(0.0)),
        runs_n = q.executions,
        runs = format::count(q.executions)
    );
    words.verify = vec![match (!workload.is_windowed()).then(|| workload.source_name()) {
        Some(source) => t!("check.big_result.verify.between_scans", source = source, now = now),
        None => t!("check.big_result.verify.rescan"),
    }];
    words
}

fn export_runs(workload: &Workload, runs: f64) -> String {
    let times = |n: f64| t!("support.times", n = n.round(), count = format::count(n.round()));
    match workload.measurement_hours() {
        Some(hours) if hours >= culprit_core::PER_DAY_MIN_HOURS => {
            let rate = workload.per_day(runs).unwrap_or_default();
            if rate < 1.0 {
                t!("support.runs.in", times = times(runs), window = workload.window_phrase())
            } else {
                t!("support.runs.per_day", times = times(rate))
            }
        }
        Some(hours) => t!("support.runs.in", times = times(runs), window = culprit_core::span_words(hours)),
        None => t!("support.runs.over", times = times(runs), window = workload.window_phrase()),
    }
}

fn big_result_finding(_: &Snapshot, case: BigResult<'_>) -> Finding {
    let verdict = verdict(&case);
    let words = words(&case);
    let last_seen = case.q.last_seen.clone();
    let mut finding = kit::legacy(&DECLARATION, decision(case), verdict, words);
    finding.last_seen = last_seen;
    finding
}
