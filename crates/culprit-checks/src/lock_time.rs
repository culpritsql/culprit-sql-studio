//! Assess admitted statement lock measurements without assigning a blocker or elapsed share.

use std::sync::LazyLock;

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, Scan, ScoreBasis, SharedCheck, Tense, Verdict, Wording,
    Words, WorstCases,
    engine_policy::AnalysisPolicies,
    evidence::{
        LockAdvice, complete_workload, lock_advice, query_stopped, rate_per_day,
        requirements::{QueryMeasure, Requirement},
        severity_for_share,
    },
    lock_advice::{CaptureWords, LockHolder},
    query_health::{LockQuestion, row_versioning_candidate, since_start_severity, totals_basis},
    workload_finding::number,
};
use culprit_model::{
    Fix, ResolvedServer, Result, SectionProvenance, Severity, Unit, UtcInstant,
    finding::{
        Category, Confidence, FindingFacts, FindingLockWait, FindingRole, FindingStatement, QueryRef, Subject,
        SubjectKind,
    },
    format, key, t,
    waits::WaitClass,
    workload::{Workload, share::WorkMeasure},
};

use crate::{
    query_family::judged::{Judged, judged},
    work_share,
};

const LOCK_HIGH_MS_PER_DAY: f64 = 30.0 * 60_000.0;
pub(crate) const LOCK_MEDIUM_MS_PER_DAY: f64 = 5.0 * 60_000.0;
const MIN_RECORDED_LOCK_MS: f64 = 10_000.0;
pub(crate) const MATERIAL_LOCK_RUNTIME_RATIO: f64 = 0.25;

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        SharedCheck::LockTime,
        Category::Queries,
        culprit_check_kit::who::LOCK_TIME,
        &[Requirement::Query(QueryMeasure::Waits(culprit_model::waits::WaitClass::Lock))],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.lock_time.info.title"),
            description: culprit_model::t!("check.lock_time.info.description"),
        },
    );
    declaration.refine_role = Some(FindingRole::LockTime);
    declaration
});

pub struct LockTimeDiagnosis<'a> {
    policies: &'a AnalysisPolicies,
    origin: SectionProvenance,
    log_waits: CaptureWords,
}

impl<'a> LockTimeDiagnosis<'a> {
    pub fn bind(policies: &'a AnalysisPolicies, origin: SectionProvenance, log_waits: CaptureWords) -> Self {
        Self { policies, origin, log_waits }
    }
}

pub struct LockWait<'s> {
    question: LockQuestion<'s>,
    statement: Judged<'s>,
    /// What the source recorded for the whole statement, and what else it did most of.
    recorded: Option<Box<FindingStatement>>,
    recorded_ms: f64,
    per_execution_ms: Option<f64>,
    severity: Severity,
    ranking_score: f64,
    no_rate: bool,
    complete: bool,
    versioning_candidate: bool,
}

impl Diagnosis for LockTimeDiagnosis<'_> {
    type Case<'s> = LockWait<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn list(&self, _: &Self::Case<'_>) -> Option<WorstCases> {
        Some(WorstCases::first(5))
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        scan.require_origin(&self.origin)?;
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else { return Ok(Vec::new()) };
        let total_runtime = Some(workload.total_time_ms).filter(|total| total.is_finite() && *total > 0.0);
        let complete = complete_workload(workload, &fields.sources);
        let mut cases = Vec::new();
        let policy = self.policies.statements_for(scan.engine());
        let server = ResolvedServer::open(scan.server(), scan.engine())?;
        let timing = (policy.inflated_lock_time)(server, &fields.settings);
        let versioning_disabled = (policy.read_versioning_disabled)(&fields.settings);
        for statement in judged(workload, scan.application_queries()) {
            let query = statement.query;
            let waited: Vec<_> =
                statement.queries.iter().filter_map(|query| query.observed_wait_ms(WaitClass::Lock)).collect();
            if waited.is_empty() {
                continue;
            }
            let (recorded_ms, total_time_ms): (f64, f64) = (waited.iter().sum(), statement.time_ms());
            if recorded_ms < MIN_RECORDED_LOCK_MS
                || (total_time_ms.is_finite()
                    && total_time_ms > 0.0
                    && recorded_ms < total_time_ms * MATERIAL_LOCK_RUNTIME_RATIO)
            {
                continue;
            }
            if statement.queries.iter().any(|query| {
                timing.as_ref().is_some_and(|rule| rule.counts_run(query))
                    || crate::failing_query::diagnoses_lock_timeout(policy.failures, scan.engine().spec(), query)
            }) {
                continue;
            }
            // Native totals are rated over their native window, never projected onto current scan cadence.
            let daily_ms = rate_per_day(scan, Some(recorded_ms));
            let comparison =
                total_runtime.map(|total| recorded_ms / total).filter(|ratio| ratio.is_finite()).unwrap_or(0.0);
            let by_amount = since_start_severity(daily_ms, LOCK_HIGH_MS_PER_DAY, LOCK_MEDIUM_MS_PER_DAY);
            let severity = severity_for_share(comparison).min(by_amount);
            let runs = statement.runs();
            let per_execution_ms =
                (runs.is_finite() && runs > 0.0).then(|| recorded_ms / runs).filter(|mean| mean.is_finite());
            cases.push(LockWait {
                question: LockQuestion {
                    query,
                    workload,
                    settings: &fields.settings,
                    waits: None,
                    advice: lock_advice(Some(workload), query, complete, None),
                },
                recorded_ms,
                per_execution_ms,
                severity,
                ranking_score: culprit_check_kit::share_score(comparison)
                    .min(100.0)
                    .max(culprit_check_kit::severity_score(severity)),
                no_rate: daily_ms.is_none(),
                complete: statement.queries.iter().all(|query| query.measured_wait_ms(WaitClass::Lock).is_some()),
                versioning_candidate: versioning_disabled
                    && query
                        .whole_text()
                        .is_some_and(|text| row_versioning_candidate(text, query.plan.as_ref(), scan.engine().spec())),
                recorded: statement.family.and_then(|family| work_share::facts(workload, family)),
                statement,
            });
        }
        cases.sort_by(|a, b| b.ranking_score.total_cmp(&a.ranking_score));
        Ok(cases.into_iter().map(|case| decision(case, complete)).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: DECLARATION.category,
            severity: case.severity,
            confidence: Confidence::High,
            actionability: Default::default(),
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(wording, case, self.log_waits)
    }
}

culprit_check_kit::diagnose!(LockTimeDiagnosis<'_>);

fn decision(case: LockWait<'_>, complete: bool) -> Decision<LockWait<'_>> {
    let LockWait { ref question, recorded_ms, per_execution_ms, versioning_candidate, ranking_score, .. } = case;
    let query = question.query;
    let mut metrics = vec![number(key!("check.lock_time.metric.lock_wait"), recorded_ms, Unit::Ms)];
    if let Some(mean) = per_execution_ms {
        metrics.push(number(key!("check.lock_time.metric.per_run"), mean, Unit::Ms));
    }
    let evidence = Evidence {
        metrics,
        impact: ImpactEvidence { score: ScoreBasis::Explicit(ranking_score), ..Default::default() },
        queries: case
            .statement
            .queries
            .iter()
            .map(|query| QueryRef { id: query.id.clone(), plan_node: None, note: None })
            .collect(),
        last_seen: query.last_seen.as_deref().and_then(|at| UtcInstant::parse(at).ok()),
        ..Default::default()
    };
    let mut facts = FindingFacts {
        lock_wait: Some(FindingLockWait { ms: recorded_ms, versioning_candidate }),
        recorded_statement: case.recorded.clone(),
        ..Default::default()
    };
    facts.advice.running_totals_explained = !question.workload.is_windowed();
    let tense = historical(question.workload, &case.statement, complete);
    Decision {
        subject_key: query.id.clone(),
        subject: Subject { kind: SubjectKind::Query, name: query.id.clone() },
        case,
        evidence,
        facts,
        tense,
        rate_basis: Default::default(),
    }
}

fn historical(workload: &Workload, statement: &Judged<'_>, complete: bool) -> Tense {
    let stopped = |query| query_stopped(workload, query, complete).is_some();
    if statement.queries.iter().all(|query| stopped(query)) { Tense::Historical } else { Tense::Current }
}

fn words(wording: &Wording<'_>, wait: &LockWait<'_>, log_waits: CaptureWords) -> Words {
    let query = wait.question.query;
    let workload = wait.question.workload;
    let recorded = format::duration(wait.recorded_ms);
    let mut words = Words {
        title: t!(
            "check.lock_time.title.recorded",
            handle = wording.query_handle_of(query).leading_words(),
            tense = if wording.tense() == Tense::Historical { "past" } else { "present" },
            lock = &recorded
        ),
        summary: t!("check.lock_time.summary.waited", lock = &recorded, period = workload.window_phrase()),
        impact_label: t!("check.lock_time.impact", lock = &recorded),
        metric_labels: vec![t!("check.lock_time.metric.lock_wait")],
        ..Default::default()
    };
    if let Some(recorded) = &wait.recorded {
        let said = WorkMeasure::Wait { class: WaitClass::Lock };
        let more = work_share::whole_statement(recorded, said);
        words.summary = std::iter::once(words.summary).chain(more).collect::<Vec<_>>().join(" ");
    }
    if wait.per_execution_ms.is_some() {
        words.metric_labels.push(t!("check.lock_time.metric.per_run"));
    }
    if let Some(period) = totals_basis(workload, query) {
        for label in &mut words.metric_labels {
            *label = t!("common.metric.over", label = &*label, span = &period);
        }
    }
    if wait.no_rate {
        words.caveats.push(t!("check.lock_time.caveat.no_rate"));
    }
    if !wait.complete {
        words.caveats.push(t!("check.lock_time.caveat.partial"));
    }
    let LockHolder { lead, sql } = wait.question.word(wording, log_waits);
    words.fix = Some(Fix {
        summary: match (wait.versioning_candidate, wait.question.advice == LockAdvice::Live) {
            (true, true) => t!("check.lock_time.fix.versioning_live"),
            (true, false) => t!("check.lock_time.fix.versioning", lead = &lead),
            (false, _) => t!("check.lock_time.fix.holders", lead = &lead),
        },
        sql: sql.map(culprit_model::SuggestedSql::advice),
        cost: None,
    });
    words.verify = vec![if workload.is_windowed() {
        t!("check.lock_time.verify.rescan")
    } else {
        t!(
            "check.lock_time.verify.between_scans",
            source = workload.source_name(),
            now = t!("check.lock_time.verify.now", lock = &recorded)
        )
    }];
    words
}

#[cfg(test)]
mod tests;
