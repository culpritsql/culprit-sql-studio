//! Checks over the workload timeline: queries that got slower at a point in time.

use crate::analysis::evidence::{QueryMeasure, Requirement as Evidence};
use crate::{
    Finding, PlanVariant, QueryStat, QueryTrend, SnapshotDraft as Snapshot, Timeline, TimelineSource, Workload,
};
use culprit_model::finding::{Category, CheckInfo, Confidence, SubjectKind};
use culprit_model::{Fix, Severity, Unit, format, key, t};

use crate::analysis::queries::time_noun;
use crate::analysis::support::*;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, ImpactEvidence, Scan, ScoreBasis, Tense, Verdict, Wording, Words,
    evidence::RateBasis,
};
use culprit_model::{
    CheckId, Result, WorkloadKind,
    finding::{FindingFacts, FindingPlanChange, FindingRole},
};
use std::sync::LazyLock;

/// "Much slower": the average run takes at least twice as long as before, and a few milliseconds more.
pub(super) const MIN_FACTOR: f64 = 2.0;
pub(super) const MIN_EXTRA_MS: f64 = 2.0;
/// A bucket counts as slow at 1.5× the old average; most buckets after the change must be slow, few before it.
const SLOW_BUCKET: f64 = 1.5;
const MIN_RECENT_SLOW: f64 = 0.7;
const MAX_BASELINE_SLOW: f64 = 0.3;
pub(super) const MIN_BASELINE_RUNS: f64 = 20.0;
pub(super) const MIN_RECENT_RUNS: f64 = 10.0;

pub fn regression_info(engines: crate::CheckEngines<'_>) -> CheckInfo {
    CheckInfo {
        id: crate::CheckId::parse("regression").expect("declared check ID"),
        title: t!("check.regression.info.title"),
        category: Category::Queries,
        engines: engines.where_supported(|s| s.query_plans_or_regression),
        requires: vec![],
        description: t!("check.regression.info.description"),
    }
}

check!(
    RegressionCheck: regression_info, select = roster,
    decide = regressions_in, policy = admitted,
    render = regression_finding,
    case<'s> = (crate::EngineAccess, Regression<'s>),
    evidence = &[Evidence::Query(QueryMeasure::Timeline)],
);

/// Where a query's average duration stepped up and stayed up.
#[derive(Debug, PartialEq)]
pub(crate) struct Shift {
    /// First bucket of the slow period.
    pub start: usize,
    pub before_ms: f64,
    pub after_ms: f64,
    pub after_runs: f64,
    pub after_time_ms: f64,
}

impl Shift {
    fn factor(&self) -> f64 {
        self.after_ms / self.before_ms.max(0.001)
    }

    fn extra_ms(&self) -> f64 {
        (self.after_ms - self.before_ms) * self.after_runs
    }
}

/// The split of the timeline into a normal "before" and a slow "after" that explains the most extra time.
pub(crate) fn shift(trend: &QueryTrend, buckets: usize) -> Option<Shift> {
    let known: Vec<Option<(f64, f64)>> = (0..buckets)
        .map(|i| {
            let time = (*trend.time_ms.get(i)?)?;
            let runs = (*trend.executions.get(i)?)?;
            (runs > 0.0).then_some((time, runs))
        })
        .collect();
    let totals = |range: std::ops::Range<usize>| {
        known[range].iter().flatten().fold((0.0, 0.0, 0usize), |(t, r, n), (bt, br)| (t + bt, r + br, n + 1))
    };
    let mut best: Option<Shift> = None;
    for start in 2..buckets {
        let (before_time, before_runs, before_buckets) = totals(0..start);
        let (after_time, after_runs, after_buckets) = totals(start..buckets);
        if before_buckets < 2 || after_buckets < 2 || before_runs < MIN_BASELINE_RUNS || after_runs < MIN_RECENT_RUNS {
            continue;
        }
        let before_ms = before_time / before_runs;
        let after_ms = after_time / after_runs;
        if after_ms < before_ms * MIN_FACTOR || after_ms - before_ms < MIN_EXTRA_MS {
            continue;
        }
        let slow = |b: &Option<(f64, f64)>| b.is_some_and(|(t, r)| t / r >= before_ms * SLOW_BUCKET);
        if !slow(&known[start]) {
            continue;
        }
        let slow_after = known[start..].iter().filter(|b| slow(b)).count() as f64 / after_buckets as f64;
        let slow_before = known[..start].iter().filter(|b| slow(b)).count() as f64 / before_buckets as f64;
        if slow_after < MIN_RECENT_SLOW || slow_before > MAX_BASELINE_SLOW {
            continue;
        }
        let candidate = Shift { start, before_ms, after_ms, after_runs, after_time_ms: after_time };
        if best.as_ref().is_none_or(|b| candidate.extra_ms() > b.extra_ms()) {
            best = Some(candidate);
        }
    }
    best
}

/// A statement whose runs got much slower at a point in the timeline and stayed slower, and what that establishes.
pub struct Regression<'s> {
    query: &'s QueryStat,
    timeline: &'s Timeline,
    shift: Shift,
    /// When the slow period began: the start of its first bucket.
    since: &'s str,
    /// Hours from then to the timeline's end.
    after_hours: f64,
    /// A slower plan that first ran when it got slower, and the faster one before it.
    plan: Option<PlanChange<'s>>,
    db_time_share: f64,
    workload_kind: Option<WorkloadKind>,
    automatic_plan_correction: Option<bool>,
    score: f64,
    severity: Severity,
    confidence: Confidence,
    /// The server started just before the step, with no plan change to explain it: a cold cache may.
    restarted: bool,
}

/// The six statements that got slower by the most, of those whose step is a real part of the workload.
fn regressions_in(snapshot: &Snapshot, access: crate::EngineAccess) -> Vec<(crate::EngineAccess, Regression<'_>)> {
    regressions(snapshot, app_queries_in(snapshot, access)).into_iter().map(|case| (access, case)).collect()
}

fn regressions<'s>(snapshot: &'s Snapshot, queries: impl Iterator<Item = &'s QueryStat>) -> Vec<Regression<'s>> {
    let Some(workload) = &snapshot.workload else { return Vec::new() };
    regression_cases(workload, snapshot.server.started_at.as_deref(), queries)
}

fn regression_cases<'s>(
    workload: &'s Workload,
    started_at: Option<&str>,
    queries: impl Iterator<Item = &'s QueryStat>,
) -> Vec<Regression<'s>> {
    let Some(timeline) = workload.timeline.as_ref().filter(|t| t.len() >= 4) else { return Vec::new() };
    // A bucket of the slow query log averages the runs it kept, the slow ones: a wider tail (one lock episode) reads as
    // the statement getting slower while its typical run didn't change.
    if matches!(timeline.source, TimelineSource::SlowLog | TimelineSource::TerminalQueryLog) {
        return Vec::new();
    }
    let mut cases: Vec<Regression> = queries
        .filter_map(|q| {
            // Only the buckets that account for the statement (`Timeline::statement_bucket`): never one the source
            // can't account for in full, nor one where it ran more than the whole database did.
            let trend = q.trend.as_ref()?;
            let (time_ms, executions) = (0..timeline.len())
                .map(|i| timeline.statement_bucket(trend, i).map_or((None, None), |(t, r)| (Some(t), Some(r))))
                .unzip();
            let s = shift(&QueryTrend { time_ms, executions }, timeline.len())?;
            regression_of(workload, started_at, timeline, q, s)
        })
        .collect();
    cases.sort_by(|a, b| b.score.total_cmp(&a.score));
    cases.truncate(6);
    cases
}

fn regression_of<'s>(
    workload: &Workload,
    started_at: Option<&str>,
    timeline: &'s Timeline,
    q: &'s QueryStat,
    s: Shift,
) -> Option<Regression<'s>> {
    let (since, _) = timeline.bounds(s.start);
    let since_epoch = parse_epoch_seconds(since)?;
    let end_epoch = parse_epoch_seconds(&timeline.end)?;
    let after_hours = ((end_epoch - since_epoch) / 3600.0).max(1.0 / 60.0);
    let workload_after = measured_time(&timeline.time_ms[s.start..])?;
    if workload_after <= 0.0 {
        return None;
    }
    let share_after = (s.after_time_ms / workload_after).clamp(0.0, 1.0);
    let extra_share = (s.extra_ms() / workload_after).clamp(0.0, 1.0);
    if extra_share < 0.01 && share_after < 0.03 {
        return None;
    }
    let plan = plan_change(timeline, q, &s);
    let factor = s.factor();
    // Runs that came in bursts are graded on their total, never extrapolated to a day.
    let hours = if workload.cadence(q).is_burst() { after_hours.max(24.0) } else { after_hours };
    let amount = severity_for_recent_time(hours, s.after_time_ms, 1.0);
    let mut severity = severity_for_share(share_after).min(amount);
    if factor >= 3.0 && extra_share >= 0.05 {
        severity = severity.max(Severity::Medium.min(amount));
    }
    let mut confidence =
        if timeline.source == TimelineSource::QueryStore { Confidence::High } else { Confidence::Medium };
    // A server that started just before the step runs its first hours on a cold cache: slower, and not for good. Under
    // a day of slow runs since then it is something to watch, not a regression yet.
    let restarted = started_at
        .and_then(parse_epoch_seconds)
        .filter(|at| (since_epoch - 2.0 * 3600.0..=since_epoch + 3600.0).contains(at))
        .is_some()
        && after_hours < 24.0
        && plan.is_none();
    if restarted {
        severity = Severity::Low;
        confidence = Confidence::Low;
    }
    Some(Regression {
        query: q,
        timeline,
        since,
        after_hours,
        plan,
        db_time_share: workload.statement_share(q).min(1.0),
        workload_kind: workload.kind(),
        automatic_plan_correction: None,
        score: score_for_share(share_after.max(extra_share)),
        severity,
        confidence,
        restarted,
        shift: s,
    })
}

/// A measured zero contributes to the sum. A missing bucket cannot establish the workload denominator.
fn measured_time(buckets: &[Option<f64>]) -> Option<f64> {
    buckets.iter().try_fold(0.0, |total, time| Some(total + (*time)?))
}

fn regression_verdict(case: &Regression<'_>) -> culprit_check_kit::Verdict {
    culprit_check_kit::Verdict {
        severity: case.severity,
        confidence: case.confidence,
        actionability: culprit_model::finding::Actionability::OptionalImprovement,
        category: Category::Queries,
    }
}

static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    use crate::analysis::checks::pressure::kit;
    use culprit_check_kit::evidence::Requirement;
    let mut declaration = CheckDecl::new(CheckId::parse("regression").unwrap(), Category::Queries);
    declaration.applicability = Applicability::Where(|engine| engine.spec().check_support().query_plans_or_regression);
    declaration.refine_role = Some(FindingRole::Regression);
    declaration.requires = &[Requirement::Observed(|scan| {
        scan.base().fields().workload.as_ref().is_some_and(|workload| {
            workload.timeline.as_ref().is_some_and(|timeline| {
                timeline.len() >= 4
                    && !matches!(timeline.source, TimelineSource::SlowLog | TimelineSource::TerminalQueryLog)
            })
        }) && kit::assesses_all(scan, None, |query| query.trend.is_some())
    })];
    declaration
});

pub(crate) struct RegressionDiagnosis<'e> {
    pub snapshot: &'e crate::analysis::checks::pressure::kit::ScanEvidence<&'e Snapshot>,
}

impl<'e> Diagnosis for RegressionDiagnosis<'e> {
    type Case<'s> = Regression<'e>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let snapshot = *self.snapshot.open(scan)?;
        let Some(workload) = snapshot.workload.as_ref() else { return Ok(vec![]) };
        Ok(regression_cases(
            workload,
            scan.server().started_at.as_deref(),
            app_queries_in(snapshot, crate::EngineAccess::admitted(scan.engine())),
        )
        .into_iter()
        .map(|mut case| {
            case.automatic_plan_correction = scan.automatic_plan_correction();
            decision(case)
        })
        .collect())
    }

    fn verdict(&self, case: &Regression<'_>) -> Verdict {
        regression_verdict(case)
    }

    fn word(&self, wording: &Wording<'_>, case: &Regression<'_>) -> Words {
        words(case, wording.server(), wording.profile(), time_basis(case.workload_kind), case.automatic_plan_correction)
    }
}

culprit_check_kit::diagnose!(RegressionDiagnosis<'_>);

fn time_basis(kind: Option<WorkloadKind>) -> String {
    t!("queries.time_noun", of = if kind == Some(WorkloadKind::SlowLog) { "slow_log" } else { "database" })
}

fn decision(case: Regression<'_>) -> Decision<Regression<'_>> {
    use crate::analysis::checks::pressure::kit::{number, text};

    let shift = &case.shift;
    let daily = (case.after_hours >= culprit_model::workload::PER_DAY_MIN_HOURS)
        .then_some(shift.extra_ms() * 24.0 / case.after_hours);
    let mut metrics = vec![
        number(key!("check.regression.metric.before"), shift.before_ms, Unit::Ms),
        number(key!("check.regression.metric.since_then"), shift.after_ms, Unit::Ms),
        match daily {
            Some(per_day) => number(key!("common.metric.extra_time_per_day"), per_day, Unit::Ms),
            None => number(key!("common.metric.extra_time"), shift.extra_ms(), Unit::Ms),
        },
        text(key!("check.regression.metric.started"), case.since.to_owned()),
    ];
    let plan_change = case.plan.as_ref().map(|change| {
        metrics.push(text(key!("check.regression.metric.plan_change"), change.new.id.clone()));
        FindingPlanChange { from: change.old.id.clone(), to: change.new.id.clone() }
    });
    let facts = FindingFacts { focuses_plan_view: true, plan_change, ..Default::default() };
    Decision {
        subject_key: case.query.id.clone(),
        subject: subject(SubjectKind::Query, &case.query.id),
        evidence: culprit_check_kit::Evidence {
            impact: ImpactEvidence {
                score: ScoreBasis::Explicit(case.score),
                db_time_share: Some(case.db_time_share),
                time_ms_per_day: daily,
            },
            metrics,
            queries: query_refs(&[case.query]),
            ..Default::default()
        },
        facts,
        rate_basis: RateBasis::ObservedTotal,
        tense: Tense::Current,
        case,
    }
}

fn regression_finding(snapshot: &Snapshot, (access, regression): (crate::EngineAccess, Regression<'_>)) -> Finding {
    let verdict = regression_verdict(&regression);
    let words = words(
        &regression,
        &snapshot.server,
        access.profile(),
        time_noun(snapshot),
        crate::analysis::tuning::automatic_plan_correction(snapshot),
    );
    crate::analysis::checks::pressure::kit::legacy(&DECLARATION, decision(regression), verdict, words)
}

fn words(
    regression: &Regression<'_>,
    server: &culprit_model::ServerInfo,
    profile: &culprit_model::Profile,
    time: String,
    automatic_correction: Option<bool>,
) -> Words {
    let Regression { query: q, shift: s, since, .. } = regression;
    let since = *since;
    let when = when_phrase(since);
    let factor = times(s.factor());
    let mut words =
        Words { impact_label: t!("common.impact.times_slower", factor = factor.clone()), ..Default::default() };
    if regression.restarted {
        words.caveats.push(t!(
            "check.regression.caveat.restarted",
            server = profile.server_policy(server).name(),
            when = server.started_at.as_deref().map(when_phrase).unwrap_or_default()
        ));
    }
    let query = capitalize(&query_handle(q));
    words.title = match &regression.plan {
        Some(_) => t!("check.regression.title.plan_changed", query = query, factor = factor, when = when.clone()),
        None => t!("check.regression.title", query = query, factor = factor, when = when.clone()),
    };
    let before = format::duration(s.before_ms);
    let mut summary = vec![step_sentence(time, regression, false)];
    summary.push(match &regression.plan {
        Some(change) => t!(
            "check.regression.summary.plan_change",
            new = &change.new.id,
            first = change.new.first_seen.as_deref().map(when_phrase).unwrap_or_else(|| when.clone()),
            new_ms = format::duration(change.new.mean_time_ms),
            old = &change.old.id,
            old_ms = format::duration(change.old.mean_time_ms)
        ),
        // Several plans, none new around the step: it didn't come with a plan change, which isn't "the plan never changed".
        None if q.workload_plans().len() > 1 => t!("check.regression.summary.no_new_plan"),
        None => t!("check.regression.summary.plan_unknown"),
    });
    words.summary = summary.join(" ");
    words.metric_labels = vec![
        t!("check.regression.metric.before"),
        t!("check.regression.metric.since_then"),
        if regression.after_hours >= culprit_model::workload::PER_DAY_MIN_HOURS {
            t!("common.metric.extra_time_per_day")
        } else {
            t!("common.metric.extra_time")
        },
        t!("check.regression.metric.started"),
    ];
    words.metric_texts = vec![None, None, None, Some(short_when(since))];
    if let Some(change) = &regression.plan {
        words.metric_labels.push(t!("check.regression.metric.plan_change"));
        words.metric_texts.push(Some(t!("check.regression.plan_change", from = &change.old.id, to = &change.new.id)));
    }
    let force_sql = regression.plan.as_ref().and_then(|change| profile.force_plan_sql(&q.id, &change.old.id));
    words.fix = Some(match (&regression.plan, force_sql) {
        (Some(change), Some(sql)) => {
            let mut fix = vec![t!("check.regression.fix.force", plan = &change.old.id)];
            if automatic_correction == Some(true) {
                fix.push(t!("check.tuning_advice.hand_forcing_note"));
            }
            Fix { summary: fix.join(" "), sql: Some(sql), cost: None }
        }
        (Some(_), None) => Fix { summary: t!("check.regression.fix.compare_plans"), sql: None, cost: None },
        (None, _) => Fix { summary: t!("check.regression.fix.find_change", when = when), sql: None, cost: None },
    });
    words.verify = vec![t!("check.regression.verify", before = before)];
    if regression.timeline.source == TimelineSource::Scans {
        words.caveats.push(t!("check.regression.caveat.scans"));
    }
    words
}

/// The step in a regression's runs, as its own finding says it ("Until Oct 11, 10:44 UTC it averaged …"), or
/// (`told_elsewhere`) as a finding that takes it in says it ("Query Store's timeline: until …").
fn step_sentence(time: String, regression: &Regression<'_>, told_elsewhere: bool) -> String {
    let Regression { shift: s, since, after_hours, .. } = regression;
    let (until, before, after, runs) =
        (short_when(since), format::duration(s.before_ms), format::duration(s.after_ms), format::count(s.after_runs));
    // A day's worth over most of a day of slow runs; under that, their total over the span.
    let (per_day, total) = (format::duration(s.extra_ms() * 24.0 / after_hours), format::duration(s.extra_ms()));
    let span = hours_phrase(*after_hours);
    match (*after_hours >= 20.0, told_elsewhere) {
        (true, false) => t!(
            "check.regression.summary.per_day",
            until = until,
            before = before,
            after = after,
            runs = runs,
            extra = per_day,
            time = time
        ),
        (true, true) => t!(
            "check.regression.timeline.per_day",
            until = until,
            before = before,
            after = after,
            runs = runs,
            extra = per_day,
            time = time
        ),
        (false, false) => t!(
            "check.regression.summary.total",
            until = until,
            before = before,
            after = after,
            runs = runs,
            extra = total,
            time = time,
            span = span
        ),
        (false, true) => t!(
            "check.regression.timeline.total",
            until = until,
            before = before,
            after = after,
            runs = runs,
            extra = total,
            time = time,
            span = span
        ),
    }
}

/// The step in `query`'s runs as a finding that takes its regression in says it, where this scan shows one.
pub(crate) fn regression_timeline_in(snapshot: &Snapshot, query: &str, access: crate::EngineAccess) -> Option<String> {
    regression_timeline_with(snapshot, query, app_queries_in(snapshot, access))
}

fn regression_timeline_with<'s>(
    snapshot: &'s Snapshot,
    query: &str,
    queries: impl Iterator<Item = &'s QueryStat>,
) -> Option<String> {
    let regression = regressions(snapshot, queries).into_iter().find(|r| r.query.id == query)?;
    Some(step_sentence(time_noun(snapshot), &regression, true))
}

struct PlanChange<'a> {
    new: &'a PlanVariant,
    old: &'a PlanVariant,
}

/// A plan that first ran around the start of the slow period and is slower than an earlier one.
fn plan_change<'a>(timeline: &Timeline, q: &'a QueryStat, s: &Shift) -> Option<PlanChange<'a>> {
    if q.workload_plans().len() < 2 {
        return None;
    }
    let (start, end) = timeline.bounds(s.start);
    let (start, end) = (parse_epoch_seconds(start)?, parse_epoch_seconds(end)?);
    let previous = s.start.checked_sub(1).and_then(|i| parse_epoch_seconds(timeline.bounds(i).0)).unwrap_or(start);
    let new = q
        .plans
        .iter()
        .filter(|p| p.executions >= 1.0)
        .filter(|p| p.first_seen.as_deref().and_then(parse_epoch_seconds).is_some_and(|t| t >= previous && t <= end))
        .max_by(|a, b| a.executions.total_cmp(&b.executions))?;
    let old = q
        .plans
        .iter()
        .filter(|p| p.id != new.id && p.executions >= 5.0)
        .filter(|p| p.first_seen.as_deref().and_then(parse_epoch_seconds).is_none_or(|t| t < start))
        .min_by(|a, b| a.mean_time_ms.total_cmp(&b.mean_time_ms))?;
    (new.mean_time_ms >= old.mean_time_ms * SLOW_BUCKET).then_some(PlanChange { new, old })
}

/// "3.4×": how many times slower, as people say it (whole from 10×, and "2×" rather than "2.0×").
fn times(factor: f64) -> String {
    let n = if factor >= 10.0 { format!("{}", factor.round()) } else { format!("{factor:.1}") };
    let n = n.strip_suffix(".0").map(str::to_string).unwrap_or(n);
    t!("common.factor", n = format::digits(n))
}

/// Each month's short name.
const MONTHS: [&str; 12] = [
    key!("common.month.jan"),
    key!("common.month.feb"),
    key!("common.month.mar"),
    key!("common.month.apr"),
    key!("common.month.may"),
    key!("common.month.jun"),
    key!("common.month.jul"),
    key!("common.month.aug"),
    key!("common.month.sep"),
    key!("common.month.oct"),
    key!("common.month.nov"),
    key!("common.month.dec"),
];

/// The day ("Oct 9") and the time of day in UTC ("14:00") of an ISO 8601 UTC timestamp, if it has both.
fn day_and_time(iso: &str) -> Option<(String, &str)> {
    let month = iso.get(5..7).and_then(|m| m.parse::<usize>().ok()).filter(|m| (1..=12).contains(m))?;
    let day = iso.get(8..10).and_then(|d| d.parse::<u32>().ok())?;
    let time = iso.get(11..16)?;
    let month = crate::i18n::t(MONTHS[month - 1], &[]);
    Some((t!("common.date.month_day", month = month, day = day.to_string()), time))
}

/// "Oct 9, 14:00 UTC" from an ISO 8601 UTC timestamp (anything else as it is).
pub(crate) fn short_when(iso: &str) -> String {
    match day_and_time(iso) {
        Some((day, time)) => t!("common.date.short_utc", day = day, time = time),
        None => iso.to_string(),
    }
}

/// "on Oct 9 at 14:00 UTC": when something happened, for the end of a sentence.
pub(crate) fn when_phrase(iso: &str) -> String {
    match day_and_time(iso) {
        Some((day, time)) => t!("common.date.on_at_utc", day = day, time = time),
        None => t!("common.date.at", when = iso),
    }
}

fn hours_phrase(hours: f64) -> String {
    if hours >= 1.5 {
        t!("check.regression.span.hours", n = hours.round())
    } else {
        t!("check.regression.span.minutes", n = (hours * 60.0).round().max(1.0))
    }
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(first) => first.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn trend(means: &[f64], runs: f64) -> QueryTrend {
        QueryTrend {
            time_ms: means.iter().map(|m| Some(m * runs)).collect(),
            executions: means.iter().map(|_| Some(runs)).collect(),
        }
    }

    #[test]
    fn workload_denominator_distinguishes_zero_from_an_unknown_bucket() {
        assert_eq!(measured_time(&[Some(0.0), Some(200.0)]), Some(200.0));
        assert_eq!(measured_time(&[None, Some(200.0)]), None);
    }

    #[test]
    fn finds_where_a_query_stepped_up() {
        let t = trend(&[10.0, 11.0, 9.0, 10.0, 31.0, 29.0, 30.0], 20.0);
        let s = shift(&t, 7).unwrap();
        assert_eq!(s.start, 4);
        assert!((s.before_ms - 10.0).abs() < 1e-9 && (s.after_ms - 30.0).abs() < 1e-9);
    }

    #[test]
    fn ignores_noise_spikes_and_small_changes() {
        assert!(shift(&trend(&[10.0, 10.0, 60.0, 10.0, 10.0, 11.0], 20.0), 6).is_none(), "one spike");
        assert!(shift(&trend(&[10.0, 10.0, 10.0, 15.0, 15.0, 15.0], 20.0), 6).is_none(), "1.5× is not a regression");
        assert!(shift(&trend(&[0.1, 0.1, 0.1, 0.5, 0.5, 0.5], 20.0), 6).is_none(), "fractions of a millisecond");
        assert!(shift(&trend(&[10.0, 10.0, 10.0, 30.0, 30.0], 2.0), 5).is_none(), "too few runs to tell");
    }

    #[test]
    fn unknown_buckets_are_skipped() {
        let mut t = trend(&[10.0, 10.0, 10.0, 30.0, 30.0, 30.0], 20.0);
        t.time_ms[1] = None;
        t.executions[1] = None;
        assert_eq!(shift(&t, 6).unwrap().start, 3);
    }

    #[test]
    fn dates_read_naturally() {
        assert_eq!(short_when("2026-10-09T14:00:00Z"), "Oct 9, 14:00 UTC");
        assert_eq!(when_phrase("2026-10-09T14:00:00Z"), "on Oct 9 at 14:00 UTC");
        assert_eq!((times(3.42), times(2.0), times(12.4)), ("3.4×".into(), "2×".into(), "12×".into()));
    }
}
