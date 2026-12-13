//! Assess admitted statement lock measurements without assigning a blocker or elapsed share.

use crate::refine::{RefinePlan, admitted_query_plan};

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, Scan, ScoreBasis, Tense, Verdict, Wording, Words,
    engine_policy::AnalysisPolicies,
    evidence::{
        LockAdvice, Requirement, assesses_all_queries, complete_workload, lock_advice, query_stopped, rate_per_day,
        severity_for_share,
    },
    lock_advice::{CaptureWords, LockHolder},
    query_health::{LockQuestion, since_start_severity, totals_basis},
    statement_handle::{Handle, capitalize, statement_handle_of},
    workload_finding::number,
};
use culprit_model::{
    CheckId, CheckPlans, Engine, Fix, ResolvedServer, Result, SectionProvenance, Severity, Unit, UtcInstant,
    finding::{Category, Confidence, FindingFacts, FindingLockWait, FindingRole, QueryRef, Subject, SubjectKind},
    format, key, t,
    waits::WaitClass,
    workload::{QueryStat, Workload},
};

const LOCK_HIGH_MS_PER_DAY: f64 = 30.0 * 60_000.0;
const LOCK_MEDIUM_MS_PER_DAY: f64 = 5.0 * 60_000.0;
const MIN_RECORDED_LOCK_MS: f64 = 10_000.0;
const MATERIAL_LOCK_RUNTIME_RATIO: f64 = 0.25;
const MAX_LOCK_FINDINGS: usize = 5;

/// A versioning candidate is a read without an explicit request to retain locks.
/// Aggregate waits alone identify neither the blocker nor a cause.
pub fn row_versioning_candidate<P: RefinePlan, C, V, W>(
    query: &QueryStat<P, C, V, W>,
    owner: Engine,
    plans: CheckPlans<'_>,
) -> bool {
    if !matches!(statement_handle_of(&query.text), Handle::Read(_)) {
        return false;
    }
    let profile = owner.spec();
    let work = profile.plan.query_work;
    if query.plan.is_some() {
        let Some(plan) = admitted_query_plan(query, Some(plans)) else { return false };
        if &plan.engine != profile.id || work.locks_rows(plan) {
            return false;
        }
    }
    crate::heavy_query::locking_syntax(&query.text, profile.grammar(), work) == Some(false)
}

pub struct LockTimeDiagnosis<'a> {
    declaration: CheckDecl,
    policies: &'a AnalysisPolicies,
    origin: SectionProvenance,
    plans: CheckPlans<'a>,
    log_waits: CaptureWords,
    handle: fn(&culprit_model::workload::QueryStat) -> Handle,
}

impl<'a> LockTimeDiagnosis<'a> {
    pub fn bind(
        id: CheckId,
        policies: &'a AnalysisPolicies,
        origin: SectionProvenance,
        plans: CheckPlans<'a>,
        log_waits: CaptureWords,
        handle: fn(&culprit_model::workload::QueryStat) -> Handle,
    ) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Queries);
        declaration.refine_role = Some(FindingRole::LockTime);
        declaration.requires = &[Requirement::Observed(|scan| {
            assesses_all_queries(scan, None, |query| query.measured_wait_ms(WaitClass::Lock).is_some())
        })];
        Self { declaration, policies, origin, plans, log_waits, handle }
    }
}

pub struct LockWait<'s> {
    question: LockQuestion<'s>,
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
        &self.declaration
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
        for (_, query) in scan.application_queries() {
            let Some(recorded_ms) = query.observed_wait_ms(WaitClass::Lock) else { continue };
            if recorded_ms < MIN_RECORDED_LOCK_MS
                || (query.total_time_ms.is_finite()
                    && query.total_time_ms > 0.0
                    && recorded_ms < query.total_time_ms * MATERIAL_LOCK_RUNTIME_RATIO)
            {
                continue;
            }
            if timing.as_ref().is_some_and(|rule| rule.counts_run(query))
                || crate::failing_query::diagnoses_lock_timeout(policy.failures, scan.engine().spec(), query)
            {
                continue;
            }
            // Native totals are rated over their native window, never projected onto current scan cadence.
            let daily_ms = rate_per_day(scan, Some(recorded_ms));
            let comparison =
                total_runtime.map(|total| recorded_ms / total).filter(|ratio| ratio.is_finite()).unwrap_or(0.0);
            let by_amount = since_start_severity(daily_ms, LOCK_HIGH_MS_PER_DAY, LOCK_MEDIUM_MS_PER_DAY);
            let severity = severity_for_share(comparison).min(by_amount);
            let per_execution_ms = (query.executions.is_finite() && query.executions > 0.0)
                .then(|| recorded_ms / query.executions)
                .filter(|mean| mean.is_finite());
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
                complete: query.measured_wait_ms(WaitClass::Lock).is_some(),
                versioning_candidate: versioning_disabled && row_versioning_candidate(query, scan.engine(), self.plans),
            });
        }
        cases.sort_by(|a, b| b.ranking_score.total_cmp(&a.ranking_score));
        cases.truncate(MAX_LOCK_FINDINGS);
        Ok(cases.into_iter().map(|case| decision(case, complete)).collect())
    }

    fn verdict(&self, case: &Self::Case<'_>) -> Verdict {
        Verdict {
            category: self.declaration.category,
            severity: case.severity,
            confidence: Confidence::High,
            actionability: Default::default(),
        }
    }

    fn word(&self, wording: &Wording<'_>, case: &Self::Case<'_>) -> Words {
        words(wording, case, self.log_waits, self.handle)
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
        queries: vec![QueryRef { id: query.id.clone(), plan_node: None, note: None }],
        last_seen: query.last_seen.as_deref().and_then(|at| UtcInstant::parse(at).ok()),
        ..Default::default()
    };
    let mut facts = FindingFacts {
        lock_wait: Some(FindingLockWait { ms: recorded_ms, versioning_candidate }),
        ..Default::default()
    };
    facts.advice.running_totals_explained = !question.workload.is_windowed();
    let tense = historical(question.workload, query, complete);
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

fn historical(workload: &Workload, query: &culprit_model::workload::QueryStat, complete: bool) -> Tense {
    if query_stopped(workload, query, complete).is_some() { Tense::Historical } else { Tense::Current }
}

fn words(
    wording: &Wording<'_>,
    wait: &LockWait<'_>,
    log_waits: CaptureWords,
    handle: fn(&culprit_model::workload::QueryStat) -> Handle,
) -> Words {
    let query = wait.question.query;
    let workload = wait.question.workload;
    let recorded = format::duration(wait.recorded_ms);
    let mut words = Words {
        title: t!(
            "check.lock_time.title.recorded",
            handle = capitalize(&handle(query).words()),
            tense = if wording.tense() == Tense::Historical { "past" } else { "present" },
            lock = &recorded
        ),
        summary: t!("check.lock_time.summary.waited", lock = &recorded, period = workload.window_phrase()),
        impact_label: t!("check.lock_time.impact", lock = &recorded),
        metric_labels: vec![t!("check.lock_time.metric.lock_wait")],
        ..Default::default()
    };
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
