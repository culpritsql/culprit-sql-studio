//! Qualify observed JIT work and the settings advice those readings permit.

use culprit_check_kit::{
    Applicability, CheckDecl, Contributed, Decision, Diagnosis, Evidence, Scan, ScoreBasis, Tense, Verdict, Wording,
    Words,
    evidence::{RateBasis, Requirement, complete_workload, query_stopped},
    statement_handle::Handle,
    workload_finding::{number, statement_evidence, workload_at_least},
};
use culprit_model::finding::{
    Category, Confidence, ElapsedTimeExplanation, FindingCause, FindingFacts, Subject, SubjectKind,
};
use culprit_model::workload::{Cadence, QueryStat, Workload};
use culprit_model::{CheckId, EngineRefusal, Fix, Result, SettingChange, Severity, Unit, format, key, t};

pub struct JitOverheadDiagnosis {
    declaration: CheckDecl,
    queries: Contributed<Vec<usize>>,
    handle: fn(&QueryStat) -> Handle,
}

impl JitOverheadDiagnosis {
    pub fn bind(queries: Contributed<Vec<usize>>, handle: fn(&QueryStat) -> Handle) -> Self {
        let mut declaration =
            CheckDecl::new(CheckId::parse("jit-overhead").expect("declared check ID"), Category::Queries);
        declaration.applicability = Applicability::Where(|owner| owner.id() == crate::ID);
        declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
        declaration.requires = &[Requirement::Observed(|scan| {
            scan.base().fields().workload.as_ref().is_some_and(|workload| {
                workload.queries.iter().any(|query| query.costs.as_ref().is_some_and(|costs| costs.jit_ms.is_some()))
            })
        })];
        Self { declaration, queries, handle }
    }
}

impl Diagnosis for JitOverheadDiagnosis {
    type Case<'s> = JitOverhead<'s>;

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
            .map(|position| workload.queries.get(*position).ok_or(EngineRefusal::InvalidSource.into()))
            .collect::<Result<Vec<_>>>()?;
        let threshold = fields
            .settings
            .iter()
            .find(|setting| setting.name.eq_ignore_ascii_case("jit_above_cost"))
            .map(|setting| setting.value.as_str());
        let complete = complete_workload(workload, &fields.sources);
        let mut cases: Vec<_> = observed
            .into_iter()
            .filter_map(|q| {
                let jit = q.costs.as_ref()?.jit_ms.filter(|ms| *ms >= 1_000.0)?;
                let share = per_run(jit, q.total_time_ms);
                if share < 0.25 || share.is_nan() {
                    return None;
                }
                let severity = if share >= 0.5
                    && workload_at_least(workload, scan.server(), scan.engine().spec(), q, jit, 60_000.0)
                {
                    Severity::Medium
                } else {
                    Severity::Low
                };
                let evidence = statement_evidence(workload, q, severity);
                let case = JitOverhead {
                    q,
                    jit,
                    share,
                    threshold,
                    fix: jit_fix(threshold),
                    severity,
                    evidence,
                    workload,
                    historical: query_stopped(workload, q, complete).is_some(),
                    burst: Some(workload.cadence(q)).filter(Cadence::is_burst),
                };
                Some(case)
            })
            .collect();
        let score = |case: &JitOverhead<'_>| match case.evidence.impact.score {
            ScoreBasis::Explicit(score) => score,
            _ => culprit_check_kit::severity_score(case.severity),
        };
        cases.sort_by(|a, b| score(b).total_cmp(&score(a)));
        cases.truncate(5);
        Ok(cases.into_iter().map(evidence).collect())
    }

    fn verdict(&self, case: &JitOverhead<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &JitOverhead<'_>) -> Words {
        words((self.handle)(case.q), case, |name, value| wording.setting_change(name, value))
    }
}

culprit_check_kit::diagnose!(JitOverheadDiagnosis);

fn per_run(total: f64, runs: f64) -> f64 {
    if runs > 0.0 { total / runs } else { 0.0 }
}

/// A statement that spends a quarter or more of its time, and a second or more in all, compiling with JIT.
pub struct JitOverhead<'s> {
    q: &'s QueryStat,
    jit: f64,
    /// JIT time against the statement's own time.
    share: f64,
    /// jit_above_cost as Culprit's session read it.
    threshold: Option<&'s str>,
    fix: JitFix,
    severity: Severity,
    evidence: Evidence,
    historical: bool,
    workload: &'s Workload,
    burst: Option<Cadence>,
}

/// What the fix does about the threshold.
#[derive(Clone, Copy)]
pub enum JitFix {
    /// The threshold Culprit read isn't a number it can raise from: turn JIT off for the application's role.
    RoleOff,
    /// Raise jit_above_cost from what Culprit read to `target`, or turn JIT off for the role instead.
    Raise { current: f64, target: f64 },
}

/// The default jit_above_cost, and the threshold the fix raises it to from there: ten times as high.
const JIT_ABOVE_COST_DEFAULT: f64 = 100_000.0;

/// Raise jit_above_cost where this server is configured, from what it is now: ten times the default, or ten times the
/// current value when that is already higher, never lower. Or turn JIT off for the application's role.
fn jit_fix(current: Option<&str>) -> JitFix {
    match current.and_then(|v| v.trim().parse::<f64>().ok()).filter(|v| v.is_finite() && *v >= 0.0) {
        Some(current) => JitFix::Raise { current, target: (current.max(JIT_ABOVE_COST_DEFAULT) * 10.0).round() },
        None => JitFix::RoleOff,
    }
}

fn evidence(mut case: JitOverhead<'_>) -> Decision<JitOverhead<'_>> {
    let q = case.q;
    let mut evidence = std::mem::take(&mut case.evidence);
    evidence.metrics = vec![
        number(key!("check.jit_overhead.metric.share"), case.share, Unit::Ratio),
        number(key!("check.jit_overhead.metric.per_run"), per_run(case.jit, q.executions), Unit::Ms),
        number(key!("check.jit_overhead.metric.run_time"), q.mean_time_ms, Unit::Ms),
    ];
    let mut facts = FindingFacts { cause: Some(FindingCause::JitCompilation), ..Default::default() };
    facts.advice.running_totals_explained = !case.workload.is_windowed();
    Decision {
        subject_key: q.id.clone(),
        subject: Subject { kind: SubjectKind::Query, name: q.id.clone() },
        evidence,
        facts,
        rate_basis: RateBasis::ObservedTotal,
        tense: if case.historical { Tense::Historical } else { Tense::Current },
        case,
    }
}

fn verdict(case: &JitOverhead<'_>) -> Verdict {
    Verdict {
        category: Category::Queries,
        severity: case.severity,
        confidence: Confidence::High,
        actionability: Default::default(),
    }
}

fn words(
    handle: Handle,
    case: &JitOverhead<'_>,
    change_setting: impl Fn(&str, &culprit_model::SettingValue<'_>) -> SettingChange,
) -> Words {
    let (q, jit, share) = (case.q, case.jit, case.share);
    let mut words = Words::default();
    let handle = handle.words();
    // A statement that stopped running is told in the past.
    let tense = if case.historical { "past" } else { "present" };
    words.title = if share >= 0.5 {
        t!("check.jit_overhead.title.longer", tense = tense, handle = &handle)
    } else {
        t!("check.jit_overhead.title.share", tense = tense, share = format::percent(share), handle = &handle)
    };
    words.summary = [
        t!(
            "check.jit_overhead.summary.spent",
            per_run = format::duration(per_run(jit, q.executions)),
            run = format::duration(q.mean_time_ms),
            jit = format::duration(jit),
            ran = case.burst.as_ref().and_then(Cadence::when).unwrap_or_else(|| window_words(case.workload))
        ),
        match case.threshold {
            Some(threshold) => t!("check.jit_overhead.summary.threshold", threshold = threshold),
            None => t!("check.jit_overhead.summary.threshold_unread"),
        },
        t!("check.jit_overhead.summary.pays_off"),
    ]
    .join(" ");
    words.impact_label = t!("check.jit_overhead.impact", share = format::percent(share));
    words.metric_labels = vec![
        t!("check.jit_overhead.metric.share"),
        t!("check.jit_overhead.metric.per_run"),
        t!("check.jit_overhead.metric.run_time"),
    ];
    use culprit_model::{AdviceSql, SettingValue, SuggestedSql};
    use culprit_postgres_portable::advice_fragments as frag;
    words.fix = Some(match case.fix {
        JitFix::RoleOff => Fix {
            summary: t!("check.jit_overhead.fix.role_off"),
            sql: Some(SuggestedSql::from_fragment(frag::JIT_ROLE_OFF)),
            cost: Some(t!("check.jit_overhead.fix.role_off_cost")),
        },
        JitFix::Raise { current, target } => {
            let change = change_setting("jit_above_cost", &SettingValue::number(target.round_ties_even() as i64));
            Fix {
                summary: t!("check.jit_overhead.fix.raise", current = format::count(current), how = &change.how),
                sql: Some(match change.sql {
                    Some(sql) => SuggestedSql::advice(
                        AdviceSql::from_fragment(frag::JIT_THRESHOLD_GUIDANCE)
                            .concat(sql)
                            .concat(AdviceSql::from_fragment(frag::JIT_ROLE_ALTERNATIVE)),
                    ),
                    None => SuggestedSql::from_fragment(frag::JIT_ROLE_OFF),
                }),
                cost: None,
            }
        }
    });
    // On running totals the JIT time holds every run from before the change: two scans show it.
    let now = t!(
        "check.jit_overhead.verify.now",
        jit = format::duration(jit),
        n = q.executions,
        runs = format::count(q.executions)
    );
    words.verify = vec![match (!case.workload.is_windowed()).then(|| case.workload.source_name()) {
        Some(source) => t!("check.jit_overhead.verify.between_scans", source = source, now = now),
        None => t!("check.jit_overhead.verify.rescan"),
    }];
    words
}

fn window_words(workload: &Workload) -> String {
    match workload {
        workload if workload.log.is_some() => t!("common.signals.window.over", window = workload.window_phrase()),
        workload if workload.is_windowed() => {
            t!(
                "common.signals.window.in",
                window = culprit_model::span::last_span(workload.measurement_hours().unwrap_or(0.0))
            )
        }
        workload if let Some(hours) = workload.measurement_hours().filter(|hours| *hours > 0.0) => {
            let count = |n: f64| format::digits(format!("{n}"));
            match culprit_model::span::span_length(hours) {
                culprit_model::span::SpanLength::Days(n) => {
                    t!("common.signals.window.began_days_ago", n = n, count = count(n))
                }
                culprit_model::span::SpanLength::Hours(n) => {
                    t!("common.signals.window.began_hours_ago", n = n, count = count(n))
                }
                culprit_model::span::SpanLength::Minutes(n) => {
                    t!("common.signals.window.began_minutes_ago", n = n, count = count(n))
                }
            }
        }
        _ => t!("common.signals.window.began"),
    }
}
