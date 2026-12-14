//! Evaluate the cost of observed client result rows using the admitted workload window.

use std::sync::LazyLock;

use std::collections::BTreeMap;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Scan, Tense, Verdict, Wording, Words,
    evidence::{RateBasis, Requirement, assesses_all_queries, complete_workload, query_stopped},
    severity_score as base_score, share_score as score_for_share,
    statement_handle::{Handle, capitalize},
    workload_finding::{number, statement_evidence, workload_at_least, workload_export, workload_ran_phrase},
};
use culprit_model::finding::{
    Actionability, Category, Confidence, ElapsedTimeExplanation, FindingCause, FindingFacts, Subject, SubjectKind,
};
use culprit_model::span::span_words;
use culprit_model::sql::{ReadDestination, read_destination_for_grammar};
use culprit_model::workload::{PER_DAY_MIN_HOURS, QueryStat, Workload};
use culprit_model::{CheckId, Engine, Fix, Result, ServerInfo, Severity, Unit, format, key, t};

const ROWS: &str = key!("check.big_result.metric.rows_per_run");
const RUNS: &str = key!("common.metric.runs");
const BYTES: &str = key!("check.big_result.metric.bytes_per_run");

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration =
        CheckDecl::new(CheckId::parse("big-result").expect("declared check ID"), Category::Queries, || {
            culprit_check_kit::CheckText {
                title: culprit_model::t!("check.big_result.info.title"),
                description: culprit_model::t!("check.big_result.info.description"),
            }
        });
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().query_plans_or_regression);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration.requires = &[Requirement::Observed(|scan| {
        assesses_all_queries(scan, None, |query| {
            query.rows_per_execution().is_some_and(|rows| rows.is_finite() && rows >= 0.0)
        })
    })];
    declaration
});

pub struct BigResultDiagnosis {
    plan_widths: Contributed<BTreeMap<usize, f64>>,
}

impl BigResultDiagnosis {
    pub fn bind(plan_widths: Contributed<BTreeMap<usize, f64>>) -> Self {
        Self { plan_widths }
    }
}

impl Diagnosis for BigResultDiagnosis {
    type Case<'s> = BigResult<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let widths = scan.statement_contributions(&self.plan_widths)?;
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else { return Ok(Vec::new()) };
        let observed = scan.application_queries().map(|(position, query)| {
            let width =
                query.costs.as_ref().and_then(|costs| costs.row_bytes).or_else(|| widths.get(&position).copied());
            (query, width)
        });
        let complete = complete_workload(workload, &fields.sources);
        Ok(cases(workload, scan.server(), scan.engine(), observed, |query| {
            query_stopped(workload, query, complete).is_some()
        })
        .into_iter()
        .map(decision)
        .collect())
    }

    fn verdict(&self, case: &BigResult<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &BigResult<'_>) -> Words {
        words(wording.query_handle_of(case.q), case)
    }
}

culprit_check_kit::diagnose!(BigResultDiagnosis);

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

fn cases<'s>(
    workload: &'s Workload,
    server: &ServerInfo,
    engine: Engine,
    queries: impl Iterator<Item = (&'s QueryStat, Option<f64>)>,
    stopped: impl Fn(&QueryStat) -> bool,
) -> Vec<BigResult<'s>> {
    let mut cases: Vec<_> = queries
        .filter(|(q, _)| q.executions >= 20.0)
        .filter_map(|(q, width)| {
            let rows = q.rows? / q.executions;
            (rows >= 10_000.0
                && read_destination_for_grammar(&q.text, engine.spec().grammar()) == Some(ReadDestination::Client))
            .then_some((q, rows, width))
        })
        .map(|(q, rows, width)| {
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
            let case = BigResult { q, rows, width, export, severity, workload, stopped: stopped(q) };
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
    let mut evidence = statement_evidence(case.workload, q, case.severity);
    evidence.metrics = vec![number(ROWS, case.rows, Unit::Rows), number(RUNS, q.executions, Unit::Count)];
    if let Some(width) = case.width {
        evidence.metrics.push(number(BYTES, width * case.rows, Unit::Bytes));
    }
    let mut facts = FindingFacts { cause: Some(FindingCause::ResultVolume), ..Default::default() };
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

fn words(handle: Handle, case: &BigResult<'_>) -> Words {
    let BigResult { q, rows, width, export, workload, stopped, .. } = *case;
    let mut words = Words::default();
    let handle = capitalize(&handle.words());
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
        Some(hours) if hours >= PER_DAY_MIN_HOURS => {
            let rate = workload.per_day(runs).unwrap_or_default();
            if rate < 1.0 {
                t!("support.runs.in", times = times(runs), window = workload.window_phrase())
            } else {
                t!("support.runs.per_day", times = times(rate))
            }
        }
        Some(hours) => t!("support.runs.in", times = times(runs), window = span_words(hours)),
        None => t!("support.runs.over", times = times(runs), window = workload.window_phrase()),
    }
}
