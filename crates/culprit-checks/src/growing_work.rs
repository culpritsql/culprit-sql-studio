//! Work that takes more and more time from week to week. Nobody has to act at once, but if it goes on like this, somebody
//! will have to.
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, SavedHours, Scan, ScoreBasis, SharedCheck,
    Verdict, Wording, Words,
    evidence::requirements::{QueryMeasure, Requirement},
    severity_score,
    workload_finding::number,
};
use culprit_model::{
    Fix, Result, Severity, Unit,
    finding::{Actionability, Category, Confidence, FindingFacts, Subject, SubjectKind},
    format, key,
    outlook::Outlook,
    t,
    workload::{QueryStat, Workload, share::GrowingWork},
};

use crate::{ledger::GROWN_TIMES, work_share::queries_of};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::GrowingWork,
        Category::Queries,
        culprit_check_kit::who::GROWING_WORK,
        &[Requirement::Query(QueryMeasure::GrowingWork)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.growing_work.info.title"),
            description: culprit_model::t!("check.growing_work.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.needs_hours = Some(SavedHours::GrowingWork);
    declaration.work = Some(culprit_model::workload::share::WorkMeasure::Elapsed);
    declaration
});

pub struct GrowingWorkDiagnosis;

pub struct Growing<'s> {
    work: &'s GrowingWork,
    /// The query of the statement that took most time. `None` for all statements together.
    query: Option<&'s QueryStat>,
}

/// Which of the two made the time grow, if both are known.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Reason {
    MoreRuns,
    LongerRuns,
}

impl Growing<'_> {
    fn times(&self) -> f64 {
        self.work.elapsed_ms() / self.work.week_before_ms()
    }

    fn reason(&self) -> Option<Reason> {
        let calls = self.work.calls.filter(|calls| calls.now > 0.0 && calls.week_before > 0.0)?;
        let more_runs = calls.now / calls.week_before;
        Some(if more_runs >= self.times() / more_runs { Reason::MoreRuns } else { Reason::LongerRuns })
    }
}

impl Diagnosis for GrowingWorkDiagnosis {
    type Case<'s> = Growing<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    /// What has grown is decided where the hours are kept.
    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let Some(workload) = &scan.base().fields().workload else { return Ok(Vec::new()) };
        let growing = workload.contributors.iter().flat_map(|ranked| &ranked.growing).flatten();
        Ok(growing.filter_map(|work| decision(workload, work)).collect())
    }

    fn verdict(&self, _: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: DECLARATION.category,
            severity: SEVERITY,
            confidence: Confidence::High,
            actionability: Actionability::NeedsAttention,
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(case, case.query.map(|query| wording.query_handle_of(query).leading_words()))
    }
}

culprit_check_kit::diagnose!(GrowingWorkDiagnosis);

const SEVERITY: Severity = Severity::Medium;

/// `None` for a statement without a query in this report. Nobody could look at it.
fn decision<'s>(workload: &'s Workload, work: &'s GrowingWork) -> Option<Decision<Growing<'s>>> {
    let queries = work.statement.as_ref().map(|statement| queries_of(workload, statement)).unwrap_or_default();
    let query = queries.first().and_then(|first| workload.queries.iter().find(|query| query.id == first.id));
    let (subject_key, subject) = match (&work.statement, query) {
        (None, _) => ("all".to_owned(), Subject { kind: SubjectKind::Database, name: String::new() }),
        (Some(_), Some(query)) => (query.id.clone(), Subject { kind: SubjectKind::Query, name: query.id.clone() }),
        (Some(_), None) => return None,
    };
    let days = work.days.len() as u16;
    let mut metrics = vec![
        number(key!("check.growing_work.metric.now"), work.elapsed_ms(), Unit::Ms),
        number(key!("check.growing_work.metric.week_before"), work.week_before_ms(), Unit::Ms),
    ];
    if let Some(calls) = work.calls {
        metrics.push(number(key!("check.growing_work.metric.runs"), calls.now, Unit::Count));
        metrics.push(number(key!("check.growing_work.metric.runs_week_before"), calls.week_before, Unit::Count));
    }
    Some(Decision {
        subject_key,
        subject,
        evidence: Evidence {
            metrics,
            impact: ImpactEvidence {
                score: ScoreBasis::Explicit(severity_score(SEVERITY)),
                time_ms_per_day: Some(work.elapsed_ms() / f64::from(days)),
                ..Default::default()
            },
            queries,
            ..Default::default()
        },
        facts: FindingFacts {
            outlook: Some(Outlook::GrowsEachWeek {
                elapsed_ms: work.elapsed_ms(),
                week_before_ms: work.week_before_ms(),
                days,
            }),
            ..Default::default()
        },
        rate_basis: Default::default(),
        tense: Default::default(),
        case: Growing { work, query },
    })
}

fn words(case: &Growing<'_>, handle: Option<String>) -> Words {
    let work = case.work;
    let days = work.days.len();
    let times = format::factor(case.times());
    let is_of_all = handle.is_none();
    let mut summary = vec![
        t!(
            "check.growing_work.summary.time",
            days = days,
            now = format::duration(work.elapsed_ms()),
            before = format::duration(work.week_before_ms())
        ),
        t!("check.growing_work.summary.each_day", times = format::factor(GROWN_TIMES)),
    ];
    if let Some(calls) = work.calls.filter(|calls| calls.now > 0.0 && calls.week_before > 0.0) {
        summary.push(t!(
            "check.growing_work.summary.runs",
            of = if is_of_all { "all" } else { "one" },
            now = format::count(calls.now),
            before = format::count(calls.week_before),
            each = format::duration(work.elapsed_ms() / calls.now),
            each_before = format::duration(work.week_before_ms() / calls.week_before)
        ));
    }
    if is_of_all {
        summary.push(t!("check.growing_work.summary.all"));
    }
    let (read, hours) = (work.days.iter().map(|day| u32::from(day.read)).sum::<u32>(), days * 24);
    if (read as usize) < hours {
        summary.push(t!("check.growing_work.summary.read", read = read, hours = hours));
    }
    let mut metric_labels = vec![t!("check.growing_work.metric.now"), t!("check.growing_work.metric.week_before")];
    if work.calls.is_some() {
        metric_labels.push(t!("check.growing_work.metric.runs"));
        metric_labels.push(t!("check.growing_work.metric.runs_week_before"));
    }
    let fix = match (is_of_all, case.reason()) {
        (true, _) => t!("check.growing_work.fix.all"),
        (false, Some(Reason::MoreRuns)) => t!("check.growing_work.fix.more_runs"),
        (false, Some(Reason::LongerRuns)) => t!("check.growing_work.fix.longer_runs"),
        (false, None) => t!("check.growing_work.fix.unknown"),
    };
    Words {
        title: match handle {
            Some(query) => t!("check.growing_work.title.statement", query = query, times = &times),
            None => t!("check.growing_work.title.all", times = &times),
        },
        summary: summary.join(" "),
        impact_label: t!("check.growing_work.impact", times = &times),
        metric_labels,
        fix: Some(Fix { summary: fix, sql: None, cost: None }),
        verify: vec![t!("check.growing_work.verify")],
        ..Default::default()
    }
}

#[cfg(test)]
mod tests;
