//! Most databases wait for storage, and that's normal. When their statements wait for each other for a large part of a day,
//! more load makes it worse quickly, so it's worth a look before anybody calls it an incident.
use std::sync::LazyLock;

use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, SavedHours, Scan, ScoreBasis, SharedCheck,
    Verdict, Wording, Words,
    evidence::requirements::{QueryMeasure, Requirement},
    severity_score, share_score,
    workload_finding::number,
};
use culprit_model::{
    Fix, Result, Severity, Unit,
    finding::{Actionability, Category, Confidence, FindingFacts, QueryRef, Subject, SubjectKind},
    format, key,
    outlook::Outlook,
    t,
    waits::WaitClass,
    workload::{
        PER_DAY_MIN_HOURS, QueryStat, Workload,
        family::StatementId,
        share::{ContendedTime, ContendedWait},
    },
};

use crate::{
    lock_time::{LOCK_MEDIUM_MS_PER_DAY, MATERIAL_LOCK_RUNTIME_RATIO},
    work_share::{queries_of, unnamed},
};

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::ContentionShare,
        Category::Queries,
        culprit_check_kit::who::DAY_OF_WAITS,
        &[Requirement::Query(QueryMeasure::ContendedTime)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.contention_share.info.title"),
            description: culprit_model::t!("check.contention_share.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn;
    declaration.needs_hours = Some(SavedHours::ContendedTime);
    declaration
});

/// The day, if its statements waited for each other so long that somebody should look.
pub fn is_large(day: &ContendedTime) -> bool {
    f64::from(day.read) >= PER_DAY_MIN_HOURS
        && day.waited_ms() >= LOCK_MEDIUM_MS_PER_DAY
        && day.ratio().is_some_and(|ratio| ratio >= MATERIAL_LOCK_RUNTIME_RATIO)
}

pub struct ContentionShareDiagnosis;

pub struct ContentionShare<'s> {
    day: &'s ContendedTime,
    ratio: f64,
    /// Every kind of wait that there was, the longest first.
    waits: Vec<Waiting<'s>>,
}

struct Waiting<'s> {
    wait: &'s ContendedWait,
    /// Of the statement that waited longest, the query of this report that took most time.
    query: Option<&'s QueryStat>,
}

impl Diagnosis for ContentionShareDiagnosis {
    type Case<'s> = ContentionShare<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let Some(workload) = &scan.base().fields().workload else { return Ok(Vec::new()) };
        let day = scan.contended().filter(|day| is_large(day));
        Ok(day.and_then(|day| Some(decision(workload, day, day.ratio()?))).into_iter().collect())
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
        words(case, |query| wording.query_handle_of(query).leading_words())
    }
}

culprit_check_kit::diagnose!(ContentionShareDiagnosis);

const SEVERITY: Severity = Severity::Medium;

fn decision<'s>(workload: &'s Workload, day: &'s ContendedTime, ratio: f64) -> Decision<ContentionShare<'s>> {
    let mut waits: Vec<_> = day.waits.iter().filter(|wait| wait.waited_ms > 0.0).collect();
    waits.sort_by(|one, other| other.waited_ms.total_cmp(&one.waited_ms));
    let waiting: Vec<&StatementId> =
        waits.iter().filter_map(|wait| wait.longest.as_ref()).map(|longest| &longest.statement).collect();
    let mut queries = Vec::new();
    for query in waiting.iter().flat_map(|statement| listed_queries(workload, statement)) {
        if !queries.contains(&query) {
            queries.push(query);
        }
    }
    let score = share_score(ratio).min(100.0).max(severity_score(SEVERITY));
    Decision {
        subject_key: "day".to_owned(),
        subject: Subject { kind: SubjectKind::Database, name: String::new() },
        evidence: Evidence {
            metrics: vec![
                number(key!("check.contention_share.metric.share"), ratio, Unit::Ratio),
                number(key!("check.contention_share.metric.waited"), day.waited_ms(), Unit::Ms),
                number(key!("check.contention_share.metric.elapsed"), day.elapsed_ms, Unit::Ms),
                number(key!("check.contention_share.metric.read"), f64::from(day.read), Unit::Count),
            ],
            impact: ImpactEvidence {
                score: ScoreBasis::Explicit(score),
                db_time_share: Some(ratio),
                time_ms_per_day: Some(day.waited_ms()),
            },
            queries,
            ..Default::default()
        },
        facts: FindingFacts {
            outlook: Some(Outlook::WaitsForEachOther {
                waited_ms: day.waited_ms(),
                elapsed_ms: day.elapsed_ms,
                hours: day.hours,
                read: day.read,
            }),
            ..Default::default()
        },
        rate_basis: Default::default(),
        tense: Default::default(),
        case: ContentionShare {
            day,
            ratio,
            waits: waits.into_iter().map(|wait| Waiting { wait, query: query_of(workload, wait) }).collect(),
        },
    }
}

fn query_of<'s>(workload: &'s Workload, wait: &ContendedWait) -> Option<&'s QueryStat> {
    let statement = &wait.longest.as_ref()?.statement;
    let first = listed_queries(workload, statement).into_iter().next()?;
    workload.queries.iter().find(|query| query.id == first.id)
}

/// The day names a statement by the ID under which it goes on, and this hour can have others.
fn listed_queries(workload: &Workload, goes_on_as: &StatementId) -> Vec<QueryRef> {
    let ranked = workload.contributors.iter();
    let listed = ranked.flat_map(|ranked| {
        ranked.statements.iter().filter(|statement| ranked.followed_as(&statement.id).is(goes_on_as))
    });
    listed.flat_map(|statement| queries_of(workload, &statement.id)).collect()
}

fn words(case: &ContentionShare<'_>, handle_of: impl Fn(&QueryStat) -> String) -> Words {
    let day = case.day;
    let mut summary = vec![t!(
        "check.contention_share.summary.total",
        elapsed = format::duration(day.elapsed_ms),
        waited = format::duration(day.waited_ms())
    )];
    for Waiting { wait, query } in &case.waits {
        let of = kind(wait.class);
        summary.push(t!("check.contention_share.summary.kind", of = of, waited = format::duration(wait.waited_ms)));
        if let Some(longest) = &wait.longest {
            let handle = query.map_or_else(|| unnamed(&longest.statement), &handle_of);
            let own = format::duration(longest.waited_ms);
            summary.push(t!("check.contention_share.summary.longest", handle = handle, waited = own));
        }
    }
    summary.push(t!("check.contention_share.summary.waiting"));
    if day.read < day.hours {
        summary.push(t!("check.contention_share.summary.read", read = day.read, hours = day.hours));
    }
    let share = format::percent(case.ratio);
    Words {
        title: t!("check.contention_share.title", share = &share, hours = day.hours),
        summary: summary.join(" "),
        impact_label: t!("check.contention_share.impact", share = &share),
        metric_labels: vec![
            t!("check.contention_share.metric.share"),
            t!("check.contention_share.metric.waited"),
            t!("check.contention_share.metric.elapsed"),
            t!("check.contention_share.metric.read"),
        ],
        fix: case.waits.first().map(|longest| Fix {
            summary: t!("check.contention_share.fix", of = kind(longest.wait.class)),
            sql: None,
            cost: None,
        }),
        verify: vec![t!("check.contention_share.verify", least = format::percent(MATERIAL_LOCK_RUNTIME_RATIO))],
        ..Default::default()
    }
}

/// Selects the words in a message.
fn kind(class: WaitClass) -> &'static str {
    if class == WaitClass::Lock { "lock" } else { "latch" }
}

#[cfg(test)]
mod tests;
