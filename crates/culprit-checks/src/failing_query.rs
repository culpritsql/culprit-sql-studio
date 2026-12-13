//! Diagnose material recorded statement failures and preserve source-specific advice.

use std::collections::BTreeMap;

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, MetricEvidence, MetricValue, Scan, Tense, Verdict,
    Wording, Words,
    evidence::{Requirement, assesses_all_queries, complete_workload, lock_advice, query_stopped},
    lock_advice::{CaptureWords, LockHolder},
    query_health::{LockQuestion, NativeFailure, StatementError, per_execution},
    statement_handle::{Handle, capitalize},
    workload_finding::{number, statement_evidence, workload_at_least, workload_ran_phrase},
};
use culprit_model::{
    CheckId, EngineRefusal, Fix, MetricKey, Result, ServerInfo, Severity, Unit,
    finding::{Category, Confidence, DashboardSignalSlot, ElapsedTimeExplanation, Subject, SubjectKind},
    format, key, t,
    workload::{QueryCosts, QueryStat},
};

type NativeErrorWords = fn(Option<&str>, StatementError, Option<LockHolder>) -> Fix;

pub struct FailureDiagnosis {
    declaration: CheckDecl,
    queries: Contributed<BTreeMap<usize, NativeFailure>>,
    capture_errors: fn(&ServerInfo) -> Fix,
    capture_waits: CaptureWords,
    native_error: NativeErrorWords,
    handle: fn(&QueryStat) -> Handle,
}

impl FailureDiagnosis {
    pub fn bind(
        id: CheckId,
        queries: Contributed<BTreeMap<usize, NativeFailure>>,
        capture_errors: fn(&ServerInfo) -> Fix,
        capture_waits: CaptureWords,
        native_error: NativeErrorWords,
        handle: fn(&QueryStat) -> Handle,
    ) -> Self {
        let mut declaration = CheckDecl::new(id, Category::Queries);
        declaration.applicability = Applicability::Where(|owner| owner.spec().check_support().failing_query);
        declaration.dashboard_slot = Some(DashboardSignalSlot::FailingQuery);
        declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
        declaration.requires = &[Requirement::Observed(|scan| {
            assesses_all_queries(scan, Some("query costs"), |query| {
                query.costs.as_ref().and_then(QueryCosts::unfinished).is_some()
            })
        })];
        Self { declaration, queries, capture_errors, capture_waits, native_error, handle }
    }
}

pub struct FailingRuns<'s> {
    question: LockQuestion<'s>,
    costs: &'s QueryCosts,
    unfinished: f64,
    rate: f64,
    aborted: f64,
    failed: f64,
    timeout: Option<f64>,
    recent: bool,
    severity: Severity,
    fix: FailingFix,
}

#[derive(Clone, Copy)]
enum FailingFix {
    Timeout,
    CaptureErrors,
    Error(StatementError),
}

impl Diagnosis for FailureDiagnosis {
    type Case<'s> = FailingRuns<'s>;

    fn declaration(&self) -> &CheckDecl {
        &self.declaration
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let queries = scan.contribution(&self.queries)?;
        let fields = scan.base().fields();
        let Some(workload) = fields.workload.as_ref() else {
            return Ok(Vec::new());
        };
        let profile = scan.engine().spec();
        let windowed = profile.failing_query_windowed_aborts_without_codes();
        let complete = complete_workload(workload, &fields.sources);
        let mut decisions = Vec::new();
        for (position, native) in queries {
            let query = workload.queries.get(*position).ok_or(EngineRefusal::InvalidSource)?;
            let NativeFailure::Error(code) = *native else {
                continue;
            };
            let Some(costs) = query.costs.as_ref() else {
                continue;
            };
            let Some(unfinished) = costs.unfinished() else {
                continue;
            };
            let rate = per_execution(unfinished, query.executions);
            if !(unfinished >= 5.0 && rate >= 0.01) {
                continue;
            }
            let aborted = costs.aborted.unwrap_or(0.0);
            let failed = costs.failed.unwrap_or(0.0);
            let timeout = client_timeout(aborted, failed, costs.aborted_mean_ms);
            // Old cumulative failures only establish a current concern when a recent native error was captured.
            let recent = windowed || costs.top_error.is_some();
            let often = workload_at_least(workload, scan.server(), profile, query, unfinished, 10.0);
            let severity = if !recent {
                Severity::Low
            } else if rate >= 0.10 && often {
                Severity::High
            } else if rate >= 0.02 {
                Severity::Medium
            } else {
                Severity::Low
            };
            let fix = if windowed {
                if timeout.is_some() || aborted > failed { FailingFix::Timeout } else { FailingFix::CaptureErrors }
            } else {
                FailingFix::Error(code)
            };
            let waits = costs.failed.filter(|count| *count > 0.0);
            let question = LockQuestion {
                query,
                workload,
                settings: &fields.settings,
                waits,
                advice: lock_advice(Some(workload), query, complete, waits),
            };
            let case =
                FailingRuns { question, costs, unfinished, rate, aborted, failed, timeout, recent, severity, fix };
            let mut evidence = statement_evidence(workload, query, severity);
            evidence.metrics = metrics(&case);
            let mut facts = culprit_model::finding::FindingFacts::default();
            facts.advice.diagnostic_cleanup = matches!(fix, FailingFix::CaptureErrors);
            facts.advice.running_totals_explained = !workload.is_windowed();
            let tense =
                if query_stopped(workload, query, complete).is_some() { Tense::Historical } else { Tense::Current };
            decisions.push(Decision {
                case,
                subject_key: query.id.clone(),
                subject: Subject { kind: SubjectKind::Query, name: query.id.clone() },
                evidence,
                facts,
                tense,
                rate_basis: Default::default(),
            });
        }
        let score = |decision: &Decision<FailingRuns<'_>>| match decision.evidence.impact.score {
            culprit_check_kit::ScoreBasis::Explicit(score) => score,
            _ => unreachable!("statement evidence supplies a ranking score"),
        };
        decisions.sort_by(|a, b| score(b).total_cmp(&score(a)));
        decisions.truncate(5);
        Ok(decisions)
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
        words(wording, case, self)
    }
}

culprit_check_kit::diagnose!(FailureDiagnosis);

fn metrics(runs: &FailingRuns<'_>) -> Vec<MetricEvidence> {
    let q = runs.question.query;
    let mut metrics = vec![
        number(key!("common.metric.runs"), q.executions, Unit::Count),
        number(key!("check.failing_query.metric.unfinished"), runs.rate, Unit::Ratio),
    ];
    if runs.aborted > 0.0 {
        metrics.push(number(key!("check.failing_query.metric.cancelled"), runs.aborted, Unit::Count));
    }
    if runs.failed > 0.0 {
        metrics.push(number(key!("check.failing_query.metric.errors"), runs.failed, Unit::Count));
    }
    if let Some(ms) = runs.costs.aborted_mean_ms {
        metrics.push(number(key!("check.failing_query.metric.cancelled_after"), ms, Unit::Ms));
    }
    if let Some(error) = &runs.costs.top_error {
        metrics.push(MetricEvidence {
            key: Some(MetricKey::parse(key!("check.failing_query.metric.recent_error")).expect("declared metric key")),
            value: MetricValue::Text(error.clone()),
        });
    }
    metrics
}

pub(crate) fn every_run(rate: f64) -> bool {
    rate >= 0.999
}

/// A client command timeout: cancelled runs that last about as long as a common default (30 s, 60 s…).
pub(crate) fn client_timeout(aborted: f64, failed: f64, mean_ms: Option<f64>) -> Option<f64> {
    if aborted <= 0.0 || aborted < failed {
        return None;
    }
    let mean_ms = mean_ms?;
    [15.0, 30.0, 60.0, 120.0].into_iter().find(|s| (mean_ms / 1000.0 - s).abs() <= s * 0.1)
}

fn words(wording: &Wording<'_>, runs: &FailingRuns<'_>, diagnosis: &FailureDiagnosis) -> Words {
    let FailingRuns { question, costs, unfinished, rate, aborted, failed, timeout, .. } = runs;
    let q = question.query;
    let (unfinished, rate, aborted, failed, timeout) = (*unfinished, *rate, *aborted, *failed, *timeout);
    let handle = capitalize(&(diagnosis.handle)(q).words());
    // How often, as the title's select reads it: on every run, or a share of the time.
    let (how_often, share) = (if every_run(rate) { "every" } else { "share" }, format::percent(rate));
    // A statement that stopped running is told in the past.
    let tense = if wording.tense() == Tense::Historical { "past" } else { "present" };
    let mut title_message = None;
    let title = match (aborted > 0.0, failed > 0.0) {
        (true, true) => t!(
            "check.failing_query.title.fails_or_times_out",
            handle = &handle,
            tense = tense,
            how_often = how_often,
            share = &share
        ),
        (true, false) => match timeout {
            Some(s) => t!(
                "check.failing_query.title.times_out",
                handle = &handle,
                tense = tense,
                how_often = how_often,
                share = &share,
                seconds = format!("{s:.0}")
            ),
            None => t!(
                "check.failing_query.title.cancelled",
                handle = &handle,
                tense = tense,
                how_often = how_often,
                share = &share
            ),
        },
        _ => match &costs.top_error {
            Some(e) => {
                let message = culprit_model::message!(
                    "check.failing_query.title.fails_with",
                    handle = &handle,
                    tense = culprit_model::i18n::MessageValue::keyword(tense),
                    how_often = culprit_model::i18n::MessageValue::keyword(how_often),
                    share = culprit_model::i18n::MessageValue::Percent(rate),
                    error = culprit_model::i18n::MessageValue::EngineError(e.clone())
                );
                let rendered = message.render();
                title_message = Some(message);
                rendered
            }
            None => t!(
                "check.failing_query.title.fails",
                handle = &handle,
                tense = tense,
                how_often = how_often,
                share = &share
            ),
        },
    };
    let ran = workload_ran_phrase(Some(question.workload), q);
    let mut parts = vec![if unfinished >= q.executions {
        culprit_model::message!(
            "check.failing_query.summary.none_finished",
            n = q.executions,
            runs = culprit_model::i18n::MessageValue::Count(q.executions),
            ran = &ran
        )
    } else {
        culprit_model::message!(
            "check.failing_query.summary.unfinished",
            n = unfinished,
            unfinished = culprit_model::i18n::MessageValue::Count(unfinished),
            runs = culprit_model::i18n::MessageValue::Count(q.executions),
            ran = &ran
        )
    }];
    if aborted > 0.0 {
        parts.push(match (costs.aborted_mean_ms, timeout) {
            (Some(ms), Some(_)) => culprit_model::message!(
                "check.failing_query.summary.cancelled_timeout",
                cancelled = culprit_model::i18n::MessageValue::Count(aborted),
                after = culprit_model::i18n::MessageValue::Duration(ms)
            ),
            (Some(ms), None) => culprit_model::message!(
                "check.failing_query.summary.cancelled_after",
                cancelled = culprit_model::i18n::MessageValue::Count(aborted),
                after = culprit_model::i18n::MessageValue::Duration(ms)
            ),
            (None, _) => culprit_model::message!(
                "check.failing_query.summary.cancelled",
                cancelled = culprit_model::i18n::MessageValue::Count(aborted)
            ),
        });
    }
    if failed > 0.0 {
        parts.push(match &costs.top_error {
            Some(e) => culprit_model::message!(
                "check.failing_query.summary.errors_recent",
                failed = culprit_model::i18n::MessageValue::Count(failed),
                error = culprit_model::i18n::MessageValue::EngineError(e.clone())
            ),
            None => culprit_model::message!(
                "check.failing_query.summary.errors",
                failed = culprit_model::i18n::MessageValue::Count(failed)
            ),
        });
    }
    parts.push(culprit_model::message!("check.failing_query.summary.cost"));
    let summary_message = culprit_model::i18n::Message::paragraph(parts);
    let mut f = Words {
        title,
        summary: summary_message.render(),
        impact_label: t!("check.failing_query.impact", share = &share),
        ..Default::default()
    };
    f.messages.title = title_message;
    if failed > 0.0 && costs.top_error.is_some() {
        f.messages.summary = Some(summary_message);
    }
    let metrics = metrics(runs);
    if let Some(error) = &costs.top_error
        && let Some(idx) = u32::try_from(metrics.len().saturating_sub(1)).ok()
    {
        f.messages.metric_texts.insert(idx, culprit_model::i18n::MessageValue::EngineError(error.clone()));
    }
    f.metric_labels = metrics
        .iter()
        .map(|metric| culprit_model::i18n::t(metric.key.as_ref().expect("labeled metric").as_str(), &[]))
        .collect();
    f.fix = Some(match runs.fix {
        FailingFix::Timeout => Fix {
            summary: match runs.timeout {
                Some(seconds) => t!("check.failing_query.fix.timeout_seen", seconds = format!("{seconds:.0}")),
                None => t!("check.failing_query.fix.timeout"),
            },
            sql: None,
            cost: None,
        },
        FailingFix::CaptureErrors => (diagnosis.capture_errors)(wording.server()),
        FailingFix::Error(code) => {
            let holder =
                (code == StatementError::LockWaitTimeout).then(|| question.word(wording, diagnosis.capture_waits));
            (diagnosis.native_error)(q.query_hash.as_deref(), code, holder)
        }
    });
    // On running totals the failures hold every run from before the change: two scans show it.
    let now = t!(
        "check.failing_query.verify.now",
        unfinished = format::count(unfinished),
        n = q.executions,
        runs = format::count(q.executions)
    );
    f.verify = vec![match question.workload.is_windowed() {
        false => t!("check.failing_query.verify.between_scans", source = question.workload.source_name(), now = now),
        true => t!("check.failing_query.verify.rescan"),
    }];
    let profile = wording.profile();
    let engine = profile.product(&wording.server().product).map_or_else(|| profile.label(), |product| product.label);
    if !runs.recent {
        f.caveats.push(t!("check.failing_query.caveat.maybe_old", engine = engine));
    } else if !profile.failing_query_windowed_aborts_without_codes() {
        f.caveats.push(t!("check.failing_query.caveat.since_entry", engine = engine));
    }
    f
}
