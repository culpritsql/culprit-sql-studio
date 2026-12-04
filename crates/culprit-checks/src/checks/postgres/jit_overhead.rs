//! The `jit-overhead` check: Statements where PostgreSQL's JIT compilation (pg_stat_statements jit_* columns, 15+) takes a large part of their run time.

use std::sync::LazyLock;

use culprit_check_kit::{
    CheckDecl, Decision, Diagnosis, Scan, ScoreBasis, Tense, Verdict, Wording, Words, evidence::Requirement,
};
use culprit_core::{Cadence, Workload};
use culprit_model::UtcInstant;

use crate::checks::config::kit;
use crate::checks::signals::*;
use crate::evidence::{QueryMeasure, Requirement as Evidence};

pub fn jit_overhead_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.jit_overhead.info.title"),
        category: Category::Queries,
        engines: vec![culprit_core::engine_ids::POSTGRES],
        requires: vec![],
        description: t!("check.jit_overhead.info.description"),
    }
}

check!(
    JitOverheadCheck: jit_overhead_info,
    decide = jit_overheads, policy = admitted,
    render = jit_overhead_finding,
    case<'s> = (EngineAccess, JitOverhead<'s>),
    evidence = &[Evidence::Query(QueryMeasure::Jit)],
);

/// A statement that spends a quarter or more of its time, and a second or more in all, compiling with JIT.
#[derive(Clone)]
pub struct JitOverhead<'s> {
    q: &'s QueryStat,
    jit: f64,
    /// JIT time against the statement's own time.
    share: f64,
    /// jit_above_cost as Culprit's session read it.
    threshold: Option<&'s str>,
    fix: JitFix,
    severity: Severity,
    score: f64,
    impact: Option<(f64, Option<f64>)>,
    historical: bool,
    workload: Option<&'s Workload>,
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
pub(super) const JIT_ABOVE_COST_DEFAULT: f64 = 100_000.0;

fn jit_overheads(snapshot: &Snapshot, access: EngineAccess) -> Vec<(EngineAccess, JitOverhead<'_>)> {
    decide(snapshot, access).into_iter().map(|case| (access, case)).collect()
}

fn decide(snapshot: &Snapshot, access: EngineAccess) -> Vec<JitOverhead<'_>> {
    let threshold = snapshot.setting("jit_above_cost").map(|s| s.value.as_str());
    let mut cases: Vec<JitOverhead<'_>> = app_queries_in(snapshot, access)
        .filter_map(|q| {
            let jit = q.costs.as_ref()?.jit_ms.filter(|ms| *ms >= 1_000.0)?;
            let share = per_run(jit, q.total_time_ms);
            (share >= 0.25).then_some((q, jit, share))
        })
        .map(|(q, jit, share)| {
            // Medium needs both, as planning time does: most of the statement's time, and a minute a day of it.
            let severity = if share >= 0.5 && window_at_least(snapshot, access.profile(), q, jit, 60_000.0) {
                Severity::Medium
            } else {
                Severity::Low
            };
            let workload = snapshot.workload.as_ref();
            let impact = query_impact(snapshot, &[q]).map(|impact| (impact.share, impact.per_day_ms));
            let score = impact.map_or(0.0, |(share, _)| score_for_share(share)).max(base_score(severity));
            JitOverhead {
                q,
                jit,
                share,
                threshold,
                fix: jit_fix(threshold),
                severity,
                score,
                impact,
                historical: crate::all_stopped(snapshot, &[q]),
                workload,
                burst: workload.map(|workload| workload.cadence(q)).filter(Cadence::is_burst),
            }
        })
        .collect();
    cases.sort_by(|a, b| b.score.total_cmp(&a.score));
    cases.truncate(5);
    cases
}

/// Raise jit_above_cost where this server is configured, from what it is now: ten times the default, or ten times the
/// current value when that is already higher, never lower. Or turn JIT off for the application's role.
fn jit_fix(current: Option<&str>) -> JitFix {
    match current.and_then(|v| v.trim().parse::<f64>().ok()).filter(|v| v.is_finite() && *v >= 0.0) {
        Some(current) => JitFix::Raise { current, target: (current.max(JIT_ABOVE_COST_DEFAULT) * 10.0).round() },
        None => JitFix::RoleOff,
    }
}

fn jit_overhead_finding(snapshot: &Snapshot, (access, case): (EngineAccess, JitOverhead<'_>)) -> Finding {
    let words = words(&case, |name, value| setting_change_in(&snapshot.server, name, value, access.profile()));
    let verdict = verdict(&case);
    kit::legacy("jit-overhead", evidence(case), verdict, words)
}

fn evidence(case: JitOverhead<'_>) -> Decision<JitOverhead<'_>> {
    let q = case.q;
    let score = case.score;
    let impact = case.impact;
    let historical = case.historical;
    let explained = case.workload.is_some_and(|workload| !workload.is_windowed());
    let metrics = vec![
        kit::numeric(culprit_core::key!("check.jit_overhead.metric.share"), case.share, Unit::Ratio),
        kit::numeric(
            culprit_core::key!("check.jit_overhead.metric.per_run"),
            per_run(case.jit, q.executions),
            Unit::Ms,
        ),
        kit::numeric(culprit_core::key!("check.jit_overhead.metric.run_time"), q.mean_time_ms, Unit::Ms),
    ];
    let mut decision = kit::decision(case, &q.id, subject(SubjectKind::Query, &q.id));
    decision.evidence.queries = query_refs(&[q]);
    decision.evidence.last_seen = q.last_seen.as_deref().and_then(|at| UtcInstant::parse(at).ok());
    decision.evidence.impact.score = ScoreBasis::Explicit(score);
    decision.evidence.impact.db_time_share = impact.map(|(share, _)| share);
    decision.evidence.impact.time_ms_per_day = impact.and_then(|(_, per_day)| per_day);
    decision.evidence.metrics = metrics;
    decision.facts.advice.running_totals_explained = explained;
    decision.tense = if historical { Tense::Historical } else { Tense::Current };
    decision
}

fn verdict(case: &JitOverhead<'_>) -> Verdict {
    Verdict {
        category: Category::Queries,
        severity: case.severity,
        confidence: Confidence::High,
        actionability: Default::default(),
    }
}

fn words(case: &JitOverhead<'_>, change_setting: impl Fn(&str, &str) -> SettingChange) -> Words {
    let JitOverhead { q, jit, share, .. } = *case;
    let mut words = Words::default();
    let handle = query_handle(q);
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
    let role = "-- For the role the application connects as (takes effect on its next connections):\nALTER ROLE <app_role> SET jit = off;";
    words.fix = Some(match case.fix {
        JitFix::RoleOff => Fix {
            summary: t!("check.jit_overhead.fix.role_off"),
            sql: Some(role.into()),
            cost: Some(t!("check.jit_overhead.fix.role_off_cost")),
        },
        JitFix::Raise { current, target } => {
            let change = change_setting("jit_above_cost", &format!("{target:.0}"));
            Fix {
                summary: t!("check.jit_overhead.fix.raise", current = format::count(current), how = &change.how),
                sql: Some(match change.sql {
                    Some(sql) => format!(
                        "-- Only if the application uses the threshold Culprit read, with no role, database or session override:\n{sql}\n-- Alternative, for the application's role only:\n-- ALTER ROLE <app_role> SET jit = off;"
                    ),
                    None => role.to_string(),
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
    words.verify = vec![match case.workload.filter(|workload| !workload.is_windowed()).map(Workload::source_name) {
        Some(source) => t!("check.jit_overhead.verify.between_scans", source = source, now = now),
        None => t!("check.jit_overhead.verify.rescan"),
    }];
    words
}

fn window_words(workload: Option<&Workload>) -> String {
    match workload {
        Some(workload) if workload.log.is_some() => t!("common.signals.window.over", window = workload.window_phrase()),
        Some(workload) if workload.is_windowed() => {
            t!(
                "common.signals.window.in",
                window = culprit_core::last_span(workload.measurement_hours().unwrap_or(0.0))
            )
        }
        Some(workload) if let Some(hours) = workload.measurement_hours().filter(|hours| *hours > 0.0) => {
            let count = |n: f64| format::digits(format!("{n}"));
            match culprit_core::span_length(hours) {
                culprit_core::SpanLength::Days(n) => {
                    t!("common.signals.window.began_days_ago", n = n, count = count(n))
                }
                culprit_core::SpanLength::Hours(n) => {
                    t!("common.signals.window.began_hours_ago", n = n, count = count(n))
                }
                culprit_core::SpanLength::Minutes(n) => {
                    t!("common.signals.window.began_minutes_ago", n = n, count = count(n))
                }
            }
        }
        _ => t!("common.signals.window.began"),
    }
}

pub struct JitOverheadDiagnosis<'a>(kit::Bound<Vec<JitOverhead<'a>>>);

impl<'a> JitOverheadDiagnosis<'a> {
    pub fn from_snapshot(snapshot: &'a Snapshot, access: EngineAccess) -> culprit_model::Result<Self> {
        access.require_owner(&snapshot.server.engine)?;
        access.require_owner(culprit_core::engine_ids::POSTGRES)?;
        kit::Bound::from_snapshot(snapshot, decide(snapshot, access)).map(Self)
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = kit::declared("jit-overhead", Category::Queries, kit::POSTGRES);
    declaration.requires = &[Requirement::Observed(|scan| {
        scan.base().fields().workload.as_ref().is_some_and(|workload| {
            workload.queries.iter().any(|query| query.costs.as_ref().is_some_and(|costs| costs.jit_ms.is_some()))
        })
    })];
    declaration
});

impl<'a> Diagnosis for JitOverheadDiagnosis<'a> {
    type Case<'s> = JitOverhead<'a>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> culprit_model::Result<Vec<Decision<JitOverhead<'a>>>> {
        Ok(self.0.read(scan)?.iter().cloned().map(evidence).collect())
    }

    fn verdict(&self, case: &JitOverhead<'_>) -> Verdict {
        verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &JitOverhead<'_>) -> Words {
        words(case, |name, value| wording.setting_change(name, value))
    }
}

culprit_check_kit::diagnose!(JitOverheadDiagnosis<'_>);
