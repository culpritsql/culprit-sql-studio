//! The `tuning-advice` check: Plan-forcing and index recommendations from automatic tuning, forced plans (those that stopped applying, and those that scan where an index added since could seek), Query Store hints that stopped applying, and automatic plan correction left off.

use crate::analysis::checks::tuning::scope::{PlanCommand, plan_command};
use crate::analysis::checks::tuning::*;
use crate::analysis::evidence::Requirement as Evidence;
use crate::{AutomaticTuningOption, EngineAccess, QueryHint};
use culprit_check_kit::{CheckDecl, Decision, ScoreBasis, Verdict, Words, evidence::Requirement};
use culprit_model::t;
use std::sync::LazyLock;

use super::kit;

fn create_index_subject_key(table: &str, columns: &[String]) -> String {
    format!("create-index:{}", crate::analysis::indexes::diagnosis::index_columns_subject_key(table, columns))
}

fn drop_index_subject_key(table: &str, index: &str) -> String {
    format!("drop-index:{table}.{index}")
}

pub(crate) fn tuning_create_index_finding_id(table: &str, columns: &[String]) -> Option<crate::FindingId> {
    crate::FindingId::new(&DECLARATION.id, &create_index_subject_key(table, columns)).ok()
}

pub(crate) fn tuning_drop_index_finding_id(table: &str, index: &str) -> Option<crate::FindingId> {
    crate::FindingId::new(&DECLARATION.id, &drop_index_subject_key(table, index)).ok()
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut decl = kit::declaration(
        "tuning-advice",
        Category::Queries,
        &[Capability::QueryStore],
        &[Requirement::Source(crate::source_id::TUNING)],
    );
    decl.refine_role = Some(culprit_model::finding::FindingRole::TuningAdvice);
    decl.explains_elapsed_time = Some(culprit_model::finding::ElapsedTimeExplanation::Direct);
    decl
});

fn tuning_decision(key: impl Into<String>, kind: SubjectKind, name: impl Into<String>) -> Decision<()> {
    let mut d = kit::decision((), key, kind, name);
    d.facts.focuses_plan_view = true;
    d
}

mod forced_plans;
mod index_advice;

pub(crate) use index_advice::recommended_create;

use forced_plans::{FailureHint, Forced, ForcedPlans, ForcedScan, Forcing, forced_plans_finding, forced_scan_finding};
use index_advice::{
    CreateIndex, DropIndex, create_index_advice, create_index_finding, drop_index_advice, drop_index_finding,
};

pub fn tuning_advice_info() -> CheckInfo {
    CheckInfo {
        id: DECLARATION.id.clone(),
        title: t!("check.tuning_advice.info.title"),
        category: Category::Queries,
        engines: vec![crate::engine_ids::MSSQL],
        requires: vec![Capability::QueryStore],
        description: t!("check.tuning_advice.info.description"),
    }
}

check!(
    TuningAdviceCheck: tuning_advice_info,
    decide = tuning_cases, policy = plans,
    render = tuning_finding,
    case<'s> = TuningCase<'s>,
    evidence = &[Evidence::Source(crate::source_id::TUNING)],
);

/// What SQL Server's own tuning state establishes, one finding each.
pub struct TuningCase<'s> {
    access: EngineAccess,
    finding: TuningFinding<'s>,
    permission: TuningPermission,
}

#[derive(Clone, Copy)]
enum TuningPermission {
    Native,
    UnknownPlanScope,
    PrimaryConnectionRequired,
}

/// Advice authority is selected with the native facts, before wording a finding.
enum TuningFinding<'s> {
    /// Azure SQL's recommendation to create an index nothing else has.
    CreateIndex(CreateIndex<'s>),
    /// Azure SQL's recommendation to drop an index nothing else flags.
    DropIndex(DropIndex<'s>),
    /// A plan SQL Server recommends forcing, waiting for someone to apply it.
    ForcePlan(ForcePlan<'s>),
    /// A forced plan SQL Server could not use.
    ForcingFails(ForcingFails<'s>),
    /// A forced plan that scans a table an index could seek.
    ForcedScan(ForcedScan<'s>),
    /// The forced plans that apply.
    ForcedPlans(ForcedPlans<'s>),
    /// A Query Store hint SQL Server could not apply.
    HintFails(&'s QueryHint),
    /// Automatic plan correction set on, but not running.
    CorrectionNotRunning(&'s AutomaticTuningOption),
    /// Automatic plan correction off while this many plan fixes wait.
    CorrectionOff(usize),
}

/// A plan-forcing recommendation still waiting to be applied.
pub struct ForcePlan<'s> {
    r: &'s TuningRecommendation,
    query_id: &'s str,
    plan_id: &'s str,
    query: Option<&'s QueryStat>,
    /// The time the query took in the window, where it is among its statements.
    impact: Option<QueryImpact>,
    severity: Severity,
    /// Not among the window's statements, and Query Store says it hasn't run for over a day: (seconds, last run).
    gone: Option<(f64, &'s str)>,
    /// Automatic plan correction is on: what forcing by hand means then, instead of advice to turn it on.
    correcting: bool,
}

/// A forced plan SQL Server could not use, and why.
pub struct ForcingFails<'s> {
    plan: &'s ForcedPlan,
    query: Option<&'s QueryStat>,
    hint: Option<FailureHint>,
    gone: Option<(f64, &'s str)>,
    severity: Severity,
}

/// A day or more between `last` and the end of the scan's data, as (seconds, `last`).
pub(super) fn quiet_since<'a>(snapshot: &Snapshot, last: Option<&'a str>) -> Option<(f64, &'a str)> {
    let last = last?;
    let end = plan_workload(snapshot)?.window_end.as_deref().and_then(parse_epoch_seconds)?;
    let silence = end - parse_epoch_seconds(last)?;
    (silence >= 86_400.0).then_some((silence, last))
}

/// Waiting for someone to apply it. SQL Server applied the others itself (Verifying, Success) or let them go
/// (Reverted, Expired): a plan it forced shows among the forced plans instead.
pub(super) fn waiting(r: &TuningRecommendation) -> bool {
    r.state.as_deref().is_none_or(|s| matches!(s.to_ascii_lowercase().as_str(), "active" | "pending"))
}

/// A plan-forcing recommendation still waiting to be applied.
pub(super) fn waiting_plan_fix(r: &TuningRecommendation) -> bool {
    waiting(r) && r.query_id.is_some() && r.recommended_plan_id.is_some()
}

fn tuning_cases<'s>(snapshot: &'s Snapshot, access: EngineAccess, plans: crate::CheckPlans<'_>) -> Vec<TuningCase<'s>> {
    let Some(tuning) = &snapshot.tuning else { return Vec::new() };
    let mut out = Vec::new();
    let workload = plan_workload(snapshot);

    for r in tuning.recommendations.iter().filter(|r| waiting(r)) {
        let Some(index) = &r.index else { continue };
        if r.kind.eq_ignore_ascii_case("CreateIndex") {
            out.extend(create_index_advice(snapshot, r, index, access, plans).map(TuningFinding::CreateIndex));
        } else if r.kind.eq_ignore_ascii_case("DropIndex") {
            out.extend(drop_index_advice(snapshot, access, r, index).map(TuningFinding::DropIndex));
        }
    }

    for r in tuning.recommendations.iter().filter(|r| waiting(r)) {
        let (Some(query_id), Some(plan_id)) = (&r.query_id, &r.recommended_plan_id) else { continue };
        let query = workload.and_then(|w| w.query(query_id));
        let impact = query.and_then(|q| query_impact(snapshot, &[q]));
        out.push(TuningFinding::ForcePlan(ForcePlan {
            r,
            query_id,
            plan_id,
            query,
            severity: match &impact {
                Some(impact) => severity_for_impact(snapshot, query.as_slice(), impact),
                // SQL Server recommends from about ten seconds of estimated CPU saved: with no time in the window
                // behind it (the query is outside the top statements, or newer), it is Low until the workload shows
                // the time.
                None => Severity::Low,
            },
            impact,
            // Not among the window's queries, and Query Store says it hasn't run for over a day: most likely a
            // deploy replaced the statement, and the advice is about code that is gone.
            gone: query.is_none().then(|| quiet_since(snapshot, r.last_execution.as_deref())).flatten(),
            // Turning automatic plan correction on is advice only where it is off: on, it applies its own
            // recommendations, and forcing by hand is what the note says it is.
            correcting: automatic_plan_correction(snapshot) == Some(true),
        }));
    }

    for p in tuning.forced_plans.iter().filter(|p| p.failures > 0.0) {
        let query = workload.and_then(|w| w.query(&p.query_id));
        out.push(TuningFinding::ForcingFails(ForcingFails {
            plan: p,
            query,
            hint: p.last_failure_reason.as_deref().and_then(FailureHint::of),
            gone: query.is_none().then(|| quiet_since(snapshot, p.last_execution.as_deref())).flatten(),
            severity: if p.failures >= 100.0 { Severity::Medium } else { Severity::Low },
        }));
    }

    // Forced plans that apply: SQL Server runs each as it is, also after an index is added or the data grows.
    let mut kept: Vec<Forced<'_>> = Vec::new();
    for p in tuning.forced_plans.iter().filter(|p| p.failures <= 0.0) {
        let q = workload.and_then(|w| w.query(&p.query_id));
        let applied = tuning.recommendations.iter().find(|r| {
            r.query_id.as_deref() == Some(p.query_id.as_str())
                && r.recommended_plan_id.as_deref() == Some(p.plan_id.as_str())
        });
        let automatic = p.forcing.as_deref().is_some_and(|f| f.eq_ignore_ascii_case("AUTO"))
            || applied.is_some_and(|r| !waiting(r));
        let forced_at = applied.and_then(|r| r.applied_at.as_deref());
        let how = match automatic {
            true => Forcing::Automatic(forced_at),
            false if p.forcing.as_deref().is_some_and(|f| f.eq_ignore_ascii_case("MANUAL")) => Forcing::Hand,
            false => Forcing::Unknown,
        };
        match q.and_then(|q| forced_plans::seekable_scan(snapshot, q, &p.plan_id, plans).map(|scan| (q, scan))) {
            Some((q, scan)) => {
                out.push(TuningFinding::ForcedScan(ForcedScan::of(snapshot, p, q, how, forced_at, scan)))
            }
            None => kept.push(Forced {
                plan: p,
                query: q,
                how,
                quiet: q
                    .is_none()
                    .then(|| quiet_since(snapshot, p.last_execution.as_deref()))
                    .flatten()
                    .map(|(_, l)| l),
            }),
        }
    }
    if !kept.is_empty() {
        // Automatic plan correction keeps checking the plans it forced and unforces one that turns out slower, while
        // it is on; a plan forced by hand (or once it's off) stays forced until someone unforces it.
        let correcting = crate::analysis::tuning::automatic_plan_correction(snapshot) == Some(true);
        out.push(TuningFinding::ForcedPlans(ForcedPlans { kept, correcting }));
    }

    for h in tuning.hints.iter().filter(|h| h.failures > 0.0) {
        out.push(TuningFinding::HintFails(h));
    }

    if let Some(plan) = tuning.automatic_tuning.iter().find(|o| o.name.eq_ignore_ascii_case("FORCE_LAST_GOOD_PLAN")) {
        let desired_on = plan.desired.eq_ignore_ascii_case("ON");
        let actual_on = plan.actual.eq_ignore_ascii_case("ON");
        let waiting_fixes = tuning.recommendations.iter().filter(|r| waiting_plan_fix(r)).count();
        if desired_on && !actual_on {
            out.push(TuningFinding::CorrectionNotRunning(plan));
        } else if !actual_on && waiting_fixes > 0 {
            out.push(TuningFinding::CorrectionOff(waiting_fixes));
        }
    }
    out.into_iter()
        .map(|finding| {
            let plan_fact = matches!(
                &finding,
                TuningFinding::ForcePlan(_)
                    | TuningFinding::ForcingFails(_)
                    | TuningFinding::ForcedScan(_)
                    | TuningFinding::ForcedPlans(_)
            );
            let configuration =
                matches!(&finding, TuningFinding::CorrectionNotRunning(_) | TuningFinding::CorrectionOff(_));
            let permission = if plan_fact && workload.is_none() {
                TuningPermission::UnknownPlanScope
            } else if (plan_fact || configuration) && !can_change_plan(snapshot) {
                TuningPermission::PrimaryConnectionRequired
            } else {
                TuningPermission::Native
            };
            TuningCase { access, finding, permission }
        })
        .collect()
}

fn tuning_finding(snapshot: &Snapshot, case: TuningCase<'_>) -> Finding {
    let mut finding = match case.finding {
        TuningFinding::CreateIndex(c) => create_index_finding(snapshot, c),
        TuningFinding::DropIndex(d) => drop_index_finding(snapshot, d),
        TuningFinding::ForcePlan(p) => force_plan_finding(snapshot, p),
        TuningFinding::ForcingFails(p) => forcing_fails_finding(snapshot, p),
        TuningFinding::ForcedScan(scan) => forced_scan_finding(snapshot, scan),
        TuningFinding::ForcedPlans(plans) => forced_plans_finding(snapshot, plans),
        TuningFinding::HintFails(h) => kit::legacy(
            &DECLARATION,
            hint_fails_decision(h),
            kit::verdict(Category::Queries, Severity::Low, Confidence::High),
            hint_fails_words(h),
        ),
        TuningFinding::CorrectionNotRunning(plan) => kit::legacy(
            &DECLARATION,
            correction_decision(Severity::Medium, 0.0),
            kit::verdict(Category::Configuration, Severity::Medium, Confidence::High),
            correction_not_running_words(plan, &snapshot.server.database, case.access.profile().dialect()),
        ),
        TuningFinding::CorrectionOff(waiting) => kit::legacy(
            &DECLARATION,
            correction_decision(Severity::Low, 4.0),
            kit::verdict(Category::Configuration, Severity::Low, Confidence::Medium),
            correction_off_words(waiting, &snapshot.server.database, case.access.profile().dialect()),
        ),
    };
    finding.facts.focuses_plan_view = true;
    match case.permission {
        TuningPermission::UnknownPlanScope => {
            finding.caveats.push(t!("check.tuning_advice.plan_scope.unqualified"));
            finding.fix =
                Some(Fix { summary: t!("check.tuning_advice.plan_scope.investigation"), sql: None, cost: None });
            finding.verify = vec![t!("check.tuning_advice.plan_scope.verify")];
        }
        TuningPermission::PrimaryConnectionRequired => {
            if let Some(fix) = &mut finding.fix {
                fix.sql = None;
            }
            finding.caveats.push(t!("common.query_store.primary_configuration"));
        }
        TuningPermission::Native => {}
    }
    finding
}

/// A query's handle, or "query 123" for one that isn't among the window's statements.
fn statement(query: Option<&QueryStat>, id: &str) -> String {
    query.map(query_handle).unwrap_or_else(|| t!("check.tuning_advice.query", query = id))
}

/// The statement isn't in the window and hasn't run for a day: most likely a deploy replaced it, and the advice is
/// about code that is gone.
fn gone_decision(d: &mut Decision<()>, last: &str, score: f64) {
    d.evidence.inactive = true;
    d.evidence.impact.score = ScoreBasis::Explicit(score * 0.25);
    d.evidence.last_seen = culprit_model::UtcInstant::parse(last).ok();
}

fn gone_caveat(query_id: &str, (silence, last): (f64, &str)) -> String {
    t!(
        "check.tuning_advice.caveat.not_run_since",
        query = query_id,
        last = last.get(..16).unwrap_or(last).replace('T', " "),
        silence = format::duration(silence * 1000.0)
    )
}

fn force_plan_decision(p: &ForcePlan<'_>) -> Decision<()> {
    let mut d = tuning_decision(format!("force:{}", p.query_id), SubjectKind::Query, p.query_id);
    let r = p.r;
    if let Some(impact) = &p.impact {
        d.evidence.impact.score = ScoreBasis::DatabaseTimeShare(impact.share);
        d.evidence.impact.db_time_share = Some(impact.share);
        d.evidence.impact.time_ms_per_day = impact.per_day_ms;
    }
    if let Some(gain) = r.estimated_gain {
        d.evidence.metrics.push(kit::metric(crate::key!("check.tuning_advice.metric.cpu_saved"), gain, Unit::Ratio));
    }
    d.evidence.metrics.push(kit::text_metric(crate::key!("check.tuning_advice.metric.recommended_plan"), p.plan_id));
    if let Some(bad) = &r.regressed_plan_id {
        d.evidence.metrics.push(kit::text_metric(crate::key!("check.tuning_advice.metric.current_plan"), bad));
    }
    d.facts.recommended_plan =
        Some(crate::FindingPlanRecommendation { plan: p.plan_id.into(), cpu_saved_share: r.estimated_gain });
    if let Some(query) = p.query {
        d.evidence.queries = query_refs(&[query]);
    } else if let Some((_, last)) = p.gone {
        let score = p.impact.as_ref().map_or_else(|| base_score(p.severity), |impact| score_for_share(impact.share));
        gone_decision(&mut d, last, score);
    }
    d
}

fn force_plan_finding(snapshot: &Snapshot, p: ForcePlan<'_>) -> Finding {
    let sql = plan_command(snapshot, PlanCommand::Force, p.query_id, p.plan_id).map(|command| {
        match &snapshot.tuning.as_ref().expect("qualified tuning").plan_scope {
            crate::QueryStoreScope::Local => p.r.script.clone().unwrap_or(command),
            _ => command,
        }
    });
    let undo = plan_command(snapshot, PlanCommand::Unforce, p.query_id, p.plan_id);
    let decision = force_plan_decision(&p);
    let words = force_plan_words(&p, sql, undo, kit::metric_labels(&decision.evidence.metrics));
    let mut finding =
        kit::legacy(&DECLARATION, decision, kit::verdict(Category::Queries, p.severity, Confidence::High), words);
    finding.last_seen = p.gone.filter(|_| p.query.is_none()).map(|(_, time)| time.to_owned());
    finding
}

fn force_plan_words(p: &ForcePlan<'_>, sql: Option<String>, undo: Option<String>, labels: Vec<String>) -> Words {
    let ForcePlan { r, query_id, plan_id, query, .. } = p;
    let mut f = Words { metric_labels: labels, ..Words::default() };
    // SQL Server's gain compares the two plans' average CPU per run, not their duration.
    f.title = t!(
        "check.tuning_advice.force.title",
        plan = *plan_id,
        statement = statement(*query, query_id),
        gained = if r.estimated_gain.is_some() { "yes" } else { "no" },
        gain = r.estimated_gain.map(format::percent).unwrap_or_default()
    );
    f.summary = [
        t!(
            "check.tuning_advice.force.summary",
            query = *query_id,
            from = r.regressed_plan_id.as_deref().unwrap_or("?"),
            plan = *plan_id,
            dated = if r.valid_since.is_some() { "yes" } else { "no" },
            since = r
                .valid_since
                .as_deref()
                .map(|s| s.replace('T', " ").trim_end_matches('Z').to_string())
                .unwrap_or_default()
        ),
        if r.error_prone {
            t!("check.tuning_advice.force.error_prone")
        } else {
            t!("check.tuning_advice.force.reversible")
        },
    ]
    .join(" ");
    if let Some(impact) = &p.impact {
        f.impact_label = share_label(impact.share);
        f.impact_label_key = crate::key!("support.impact.share").into();
    } else {
        f.impact_label = t!("check.tuning_advice.force.impact");
    }
    if let Some(gone) = p.gone.filter(|_| query.is_none()) {
        f.caveats.push(gone_caveat(query_id, gone));
    }
    let automatic = match p.correcting {
        true => t!("check.tuning_advice.hand_forcing_note"),
        false => t!("check.tuning_advice.force.fix_turn_on_correction"),
    };
    f.fix = Some(Fix { summary: [t!("check.tuning_advice.force.fix"), automatic].join(" "), sql, cost: None });
    f.verify = vec![t!("check.tuning_advice.force.verify", query = *query_id, plan = *plan_id)];
    if let Some(sql) = undo {
        f.verify.push(t!("check.tuning_advice.force.verify_undo", sql = sql));
    }
    f
}

fn forcing_fails_decision(failing: &ForcingFails<'_>) -> Decision<()> {
    let p = failing.plan;
    let mut d = tuning_decision(format!("forced-failing:{}", p.query_id), SubjectKind::Query, &p.query_id);
    let score = base_score(failing.severity) + p.failures.log10().max(0.0);
    d.evidence.impact.score = ScoreBasis::Explicit(score);
    d.evidence.metrics = vec![
        kit::metric(crate::key!("check.tuning_advice.metric.forcing_failures"), p.failures, Unit::Count),
        kit::text_metric(
            crate::key!("check.tuning_advice.metric.last_reason"),
            p.last_failure_reason.clone().unwrap_or_default(),
        ),
    ];
    if let Some(query) = failing.query {
        d.evidence.queries = query_refs(&[query]);
    } else if let Some((_, last)) = failing.gone {
        gone_decision(&mut d, last, score);
    }
    d
}

fn forcing_fails_finding(snapshot: &Snapshot, failing: ForcingFails<'_>) -> Finding {
    let p = failing.plan;
    let sql = plan_command(snapshot, PlanCommand::Unforce, &p.query_id, &p.plan_id);
    let decision = forcing_fails_decision(&failing);
    let words = forcing_fails_words(&failing, sql, kit::metric_labels(&decision.evidence.metrics));
    let mut finding =
        kit::legacy(&DECLARATION, decision, kit::verdict(Category::Queries, failing.severity, Confidence::High), words);
    finding.last_seen = failing.gone.filter(|_| failing.query.is_none()).map(|(_, time)| time.to_owned());
    finding
}

fn forcing_fails_words(failing: &ForcingFails<'_>, sql: Option<String>, labels: Vec<String>) -> Words {
    let p = failing.plan;
    let mut f = Words { metric_labels: labels, ..Words::default() };
    let reason = p.last_failure_reason.clone().unwrap_or_else(|| t!("check.tuning_advice.unknown_reason"));
    let count = format::count(p.failures);
    f.title = t!(
        "check.tuning_advice.forcing_fails.title",
        statement = statement(failing.query, &p.query_id),
        n = p.failures,
        count = &count,
        reason = &reason
    );
    // The hint is its own sentence; without one, the summary ends where it did.
    f.summary = [
        t!(
            "check.tuning_advice.forcing_fails.summary",
            plan = &p.plan_id,
            query = &p.query_id,
            n = p.failures,
            count = &count,
            reason = &reason
        ),
        failing.hint.map(FailureHint::said).unwrap_or_default(),
    ]
    .join(" ");
    f.impact_label = t!("check.tuning_advice.forcing_fails.impact", n = p.failures, count = &count);
    f.metric_texts = vec![None, Some(reason)];
    if let Some(gone) = failing.gone.filter(|_| failing.query.is_none()) {
        f.caveats.push(gone_caveat(&p.query_id, gone));
    }
    f.fix = Some(Fix { summary: t!("check.tuning_advice.forcing_fails.fix"), sql, cost: None });
    f.verify = vec![t!("check.tuning_advice.forcing_fails.verify", plan = &p.plan_id)];
    f
}

fn hint_fails_decision(h: &QueryHint) -> Decision<()> {
    let subject_id = match &h.scope {
        crate::QueryStoreScope::ReplicaGroup { id } => format!("hint-failing:{}:replica:{id}", h.query_id),
        crate::QueryStoreScope::Local => format!("hint-failing:{}", h.query_id),
        crate::QueryStoreScope::Unknown => format!("hint-failing:{}:unknown:{}", h.query_id, h.hint_id),
    };
    tuning_decision(subject_id, SubjectKind::Query, &h.query_id)
}

fn hint_fails_words(h: &QueryHint) -> Words {
    let mut f = Words::default();
    let reason = h.last_failure_reason.clone().unwrap_or_else(|| t!("check.tuning_advice.unknown_reason"));
    let count = format::count(h.failures);
    f.title = t!(
        "check.tuning_advice.hint_fails.title",
        query = &h.query_id,
        n = h.failures,
        count = &count,
        reason = reason
    );
    f.summary = t!(
        "check.tuning_advice.hint_fails.summary",
        hint = h.hint.trim(),
        query = &h.query_id,
        n = h.failures,
        count = &count
    );
    f.impact_label = t!("check.tuning_advice.hint_fails.impact", n = h.failures, count = &count);
    f.fix = Some(Fix {
        summary: t!("check.tuning_advice.hint_fails.fix"),
        sql: match &h.scope {
            crate::QueryStoreScope::ReplicaGroup { id } => Some(format!(
                "EXEC sys.sp_query_store_clear_hints @query_id = {}, @replica_group_id = {id};",
                h.query_id
            )),
            crate::QueryStoreScope::Local => {
                Some(format!("EXEC sys.sp_query_store_clear_hints @query_id = {};", h.query_id))
            }
            crate::QueryStoreScope::Unknown => None,
        },
        cost: None,
    });
    f.verify = vec![t!("check.tuning_advice.hint_fails.verify")];
    match &h.scope {
        crate::QueryStoreScope::ReplicaGroup { id } => {
            f.caveats.push(t!("check.tuning_advice.hint_fails.replica", group = id))
        }
        crate::QueryStoreScope::Unknown => f.caveats.push(t!("check.tuning_advice.hint_fails.unknown_scope")),
        crate::QueryStoreScope::Local => {}
    }
    f
}

fn correction_decision(severity: Severity, extra_score: f64) -> Decision<()> {
    let mut d = tuning_decision("automatic-plan-correction", SubjectKind::Setting, "FORCE_LAST_GOOD_PLAN");
    d.evidence.impact.score = ScoreBasis::Explicit(base_score(severity) + extra_score);
    d
}

fn correction_not_running_words(plan: &AutomaticTuningOption, database: &str, dialect: &dyn crate::Dialect) -> Words {
    let db = quote_in(dialect, database);
    let mut f = Words { impact_label: t!("common.impact.setting"), ..Words::default() };
    f.title = t!("check.tuning_advice.correction_not_running.title");
    f.summary = t!(
        "check.tuning_advice.correction_not_running.summary",
        actual = &plan.actual,
        reasoned = if plan.reason.is_some() { "yes" } else { "no" },
        reason = plan.reason.as_deref().unwrap_or_default()
    );
    f.fix = Some(Fix {
        summary: t!("check.tuning_advice.correction_not_running.fix"),
        sql: Some(format!("ALTER DATABASE {db} SET QUERY_STORE (OPERATION_MODE = READ_WRITE);")),
        cost: None,
    });
    f.verify = vec![t!("check.tuning_advice.correction_not_running.verify")];
    f
}

fn correction_off_words(waiting: usize, database: &str, dialect: &dyn crate::Dialect) -> Words {
    let db = quote_in(dialect, database);
    let mut f = Words { impact_label: t!("common.impact.setting"), ..Words::default() };
    f.title = t!("check.tuning_advice.correction_off.title");
    f.summary = t!("check.tuning_advice.correction_off.summary", n = waiting, count = waiting.to_string());
    f.fix = Some(Fix {
        summary: t!("check.tuning_advice.correction_off.fix"),
        sql: Some(format!("ALTER DATABASE {db} SET AUTOMATIC_TUNING (FORCE_LAST_GOOD_PLAN = ON);")),
        cost: None,
    });
    f.verify = vec![t!("check.tuning_advice.correction_off.verify")];
    f
}
