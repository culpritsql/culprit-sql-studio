//! Checks over the workload timeline: queries that got slower at a point in time.

use culprit_check_kit::evidence::requirements::{QueryMeasure, Requirement};
use std::sync::LazyLock;

use culprit_check_kit::evidence::{RateBasis, severity_for_recent_time};
use culprit_check_kit::index_findings::{score_for_share, subject};
use culprit_check_kit::settings::parse_epoch_seconds;
use culprit_check_kit::work_comparison::{MIN_BASELINE_RUNS, MIN_EXTRA_MS, MIN_FACTOR, MIN_RECENT_RUNS};
use culprit_check_kit::workload_finding::query_refs;
use culprit_check_kit::{
    Applicability, CheckDecl, Decision, Diagnosis, Evidence, ImpactEvidence, MetricEvidence, MetricValue, OptInCheck,
    Scan, ScoreBasis, Tense, Verdict, Wording, Words,
};
use culprit_model::finding::{
    Actionability, Category, Confidence, ElapsedTimeExplanation, FindingFacts, FindingPlanChange, FindingRole,
    SubjectKind,
};
pub use culprit_model::format::{short_when, when_phrase};
use culprit_model::workload::{
    PER_DAY_MIN_HOURS, PlanVariant, QueryStat, QueryTrend, Timeline, TimelineSource, VariantIdentity, Workload,
};
use culprit_model::{CheckId, Fix, MetricKey, Result, Severity, Unit, WorkloadKind, format, key, t};

/// A bucket counts as slow at 1.5× the old average; most buckets after the change must be slow, few before it.
const SLOW_BUCKET: f64 = 1.5;
const MIN_RECENT_SLOW: f64 = 0.7;
const MAX_BASELINE_SLOW: f64 = 0.3;

/// Timing fields read from a plan variant to detect a regression's plan change.
pub trait PlanVariantTiming: VariantIdentity {
    fn executions(&self) -> f64;
    fn mean_time_ms(&self) -> f64;
    fn first_seen(&self) -> Option<&str>;
}

impl<R> PlanVariantTiming for PlanVariant<R> {
    fn executions(&self) -> f64 {
        self.executions
    }

    fn mean_time_ms(&self) -> f64 {
        self.mean_time_ms
    }

    fn first_seen(&self) -> Option<&str> {
        self.first_seen.as_deref()
    }
}

/// Where a query's average duration stepped up and stayed up.
#[derive(Debug, PartialEq)]
pub struct Shift {
    /// First bucket of the slow period.
    pub start: usize,
    pub before_ms: f64,
    pub after_ms: f64,
    pub after_runs: f64,
    pub after_time_ms: f64,
}

impl Shift {
    pub fn factor(&self) -> f64 {
        self.after_ms / self.before_ms.max(0.001)
    }

    pub fn extra_ms(&self) -> f64 {
        (self.after_ms - self.before_ms) * self.after_runs
    }
}

/// The split of the timeline into a normal "before" and a slow "after" that explains the most extra time.
pub fn shift(trend: &QueryTrend, buckets: usize) -> Option<Shift> {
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

pub struct PlanChange<'a, V> {
    pub new: &'a V,
    pub old: &'a V,
}

/// A statement whose runs got much slower at a point in the timeline and stayed slower, and what that establishes.
pub struct Regression<
    's,
    P = culprit_model::plan::PortablePlan,
    C = culprit_model::workload::QueryCosts,
    V = PlanVariant,
    W = culprit_model::waits::WaitStat,
> {
    pub query: &'s QueryStat<P, C, V, W>,
    pub timeline: &'s Timeline,
    pub shift: Shift,
    /// When the slow period began: the start of its first bucket.
    pub since: &'s str,
    /// Hours from then to the timeline's end.
    pub after_hours: f64,
    /// A slower plan that first ran when it got slower, and the faster one before it.
    pub plan: Option<PlanChange<'s, V>>,
    pub db_time_share: f64,
    pub workload_kind: Option<WorkloadKind>,
    pub automatic_plan_correction: Option<bool>,
    pub score: f64,
    pub severity: Severity,
    pub confidence: Confidence,
    /// The server started just before the step, with no plan change to explain it: a cold cache may.
    pub restarted: bool,
}

/// The six statements that got slower by the most, of those whose step is a real part of the workload.
pub fn regression_cases<'s, P, C, V: PlanVariantTiming, W>(
    workload: &'s Workload<P, C, V, W>,
    started_at: Option<&str>,
    queries: impl Iterator<Item = &'s QueryStat<P, C, V, W>>,
) -> Vec<Regression<'s, P, C, V, W>> {
    let Some(timeline) = workload.timeline.as_ref().filter(|t| t.len() >= 4) else { return Vec::new() };
    // A bucket of the slow query log averages the runs it kept, the slow ones: a wider tail (one lock episode) reads as
    // the statement getting slower while its typical run didn't change.
    if matches!(timeline.source, TimelineSource::SlowLog | TimelineSource::TerminalQueryLog) {
        return Vec::new();
    }
    let mut cases: Vec<Regression<'s, P, C, V, W>> = queries
        .filter_map(|q| {
            // Only the buckets that account for the statement (`Timeline::statement_bucket`): never one the source
            // can't account for in full, nor one where it ran more than the whole database did.
            let trend = q.trend.as_ref()?;
            let (time_ms, executions) = (0..timeline.len())
                .map(|i| timeline.statement_bucket(trend, i).map_or((None, None), |(t, r)| (Some(t), Some(r))))
                .unzip();
            let s = shift(&QueryTrend { time_ms, executions, ..Default::default() }, timeline.len())?;
            regression_of(workload, started_at, timeline, q, s)
        })
        .collect();
    cases.sort_by(|a, b| b.score.total_cmp(&a.score));
    cases.truncate(6);
    cases
}

fn regression_of<'s, P, C, V: PlanVariantTiming, W>(
    workload: &Workload<P, C, V, W>,
    started_at: Option<&str>,
    timeline: &'s Timeline,
    q: &'s QueryStat<P, C, V, W>,
    s: Shift,
) -> Option<Regression<'s, P, C, V, W>> {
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
    // Runs that came in bursts are graded on their total, never extrapolated to a day.
    let hours = if workload.cadence(q).is_burst() { after_hours.max(24.0) } else { after_hours };
    let mut severity = severity_for_recent_time(hours, s.after_time_ms, share_after);
    let mut confidence =
        if timeline.source.is_complete_interval_history() { Confidence::High } else { Confidence::Medium };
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
        score: score_for_share(share_after),
        severity,
        confidence,
        restarted,
        shift: s,
    })
}

/// A measured zero contributes to the sum. A missing bucket cannot establish the workload denominator.
pub fn measured_time(buckets: &[Option<f64>]) -> Option<f64> {
    buckets.iter().try_fold(0.0, |total, time| Some(total + (*time)?))
}

fn regression_verdict<P, C, V, W>(case: &Regression<'_, P, C, V, W>) -> Verdict {
    Verdict {
        severity: case.severity,
        confidence: case.confidence,
        actionability: Actionability::OptionalImprovement,
        category: Category::Queries,
    }
}

pub static DECLARATION: LazyLock<CheckDecl> = LazyLock::new(|| {
    let mut declaration = CheckDecl::new(
        CheckId::parse("regression").expect("declared check ID"),
        Category::Queries,
        &[Requirement::Query(QueryMeasure::Timeline)],
        || culprit_check_kit::CheckText {
            title: culprit_model::t!("check.regression.info.title"),
            description: culprit_model::t!("check.regression.info.description"),
        },
    );
    declaration.applicability = Applicability::OptIn(OptInCheck::Regression);
    declaration.refine_role = Some(FindingRole::Regression);
    declaration.explains_elapsed_time = Some(ElapsedTimeExplanation::Direct);
    declaration
});

pub struct RegressionDiagnosis;

impl Diagnosis for RegressionDiagnosis {
    type Case<'s> = Regression<'s>;

    fn declaration(&self) -> &CheckDecl {
        &DECLARATION
    }

    fn decide<'s>(&self, scan: &Scan<'s>) -> Result<Vec<Decision<Self::Case<'s>>>> {
        let Some(workload) = scan.base().fields().workload.as_ref() else { return Ok(vec![]) };
        let queries = scan.application_queries().map(|(_, query)| query);
        Ok(regression_cases(workload, scan.server().started_at.as_deref(), queries)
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
        words(case, wording, time_basis(case.workload_kind), case.automatic_plan_correction)
    }
}

culprit_check_kit::diagnose!(RegressionDiagnosis);

fn number(key: &str, value: f64, unit: Unit) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("a valid check metric key")),
        value: MetricValue::Number { value, unit },
    }
}

fn text(key: &str, value: String) -> MetricEvidence {
    MetricEvidence {
        key: Some(MetricKey::parse(key).expect("a valid check metric key")),
        value: MetricValue::Text(value),
    }
}

fn time_basis(kind: Option<WorkloadKind>) -> String {
    t!("queries.time_noun", of = if kind == Some(WorkloadKind::SlowLog) { "slow_log" } else { "database" })
}

fn decision<'s>(case: Regression<'s>) -> Decision<Regression<'s>> {
    let shift = &case.shift;
    let daily = (case.after_hours >= PER_DAY_MIN_HOURS).then_some(shift.extra_ms() * 24.0 / case.after_hours);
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
        evidence: Evidence {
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

fn words(
    regression: &Regression<'_>,
    wording: &Wording<'_>,
    time: String,
    automatic_correction: Option<bool>,
) -> Words {
    let server = wording.server();
    let profile = wording.profile();
    let Regression { query: q, shift: s, since, .. } = regression;
    let since = *since;
    let when = when_phrase(since);
    let factor = times(s.factor());
    let mut words =
        Words { impact_label: t!("common.impact.times_slower", factor = factor.clone()), ..Default::default() };
    if regression.restarted {
        words.caveats.push(t!(
            "check.regression.caveat.restarted",
            server = profile.server_name(server),
            when = server.started_at.as_deref().map(when_phrase).unwrap_or_default()
        ));
    }
    let query = capitalize(&wording.query_handle_of(q).words());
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
        if regression.after_hours >= PER_DAY_MIN_HOURS {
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
            Fix { summary: fix.join(" "), sql: Some(culprit_model::SuggestedSql::advice(sql)), cost: None }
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
/// (`told_elsewhere`) as a finding that takes it in says it (prefixed with the timeline source's name).
pub fn step_sentence<P, C, V, W>(
    time: String,
    regression: &Regression<'_, P, C, V, W>,
    told_elsewhere: bool,
) -> String {
    step_sentence_message(culprit_model::i18n::Message::from(time), regression, told_elsewhere).render()
}

/// Typed catalog-message form of [`step_sentence`] so post-record refinement preserves argument kinds.
pub fn step_sentence_message<P, C, V, W>(
    time: culprit_model::i18n::Message,
    regression: &Regression<'_, P, C, V, W>,
    told_elsewhere: bool,
) -> culprit_model::i18n::Message {
    use culprit_model::i18n::MessageValue;
    let Regression { shift: s, since, after_hours, .. } = regression;
    let until = short_when(since);
    let before = MessageValue::Duration(s.before_ms);
    let after = MessageValue::Duration(s.after_ms);
    let runs = MessageValue::Count(s.after_runs);
    let per_day = MessageValue::Duration(s.extra_ms() * 24.0 / after_hours);
    let total = MessageValue::Duration(s.extra_ms());
    let span = hours_phrase_message(*after_hours);
    match (*after_hours >= 20.0, told_elsewhere) {
        (true, false) => culprit_model::message!(
            "check.regression.summary.per_day",
            until = until,
            before = before,
            after = after,
            runs = runs,
            extra = per_day,
            time = time
        ),
        (true, true) => culprit_model::message!(
            "check.regression.timeline.per_day",
            until = until,
            before = before,
            after = after,
            runs = runs,
            extra = per_day,
            time = time
        ),
        (false, false) => culprit_model::message!(
            "check.regression.summary.total",
            until = until,
            before = before,
            after = after,
            runs = runs,
            extra = total,
            time = time,
            span = span
        ),
        (false, true) => culprit_model::message!(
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
pub fn regression_timeline_with<'s, P, C, V: PlanVariantTiming, W>(
    workload: &'s Workload<P, C, V, W>,
    started_at: Option<&str>,
    query: &str,
    queries: impl Iterator<Item = &'s QueryStat<P, C, V, W>>,
    time_noun: String,
) -> Option<String> {
    regression_timeline_message_with(
        workload,
        started_at,
        query,
        queries,
        culprit_model::i18n::Message::from(time_noun),
    )
    .map(|message| message.render())
}

/// Typed catalog-message form of [`regression_timeline_with`].
pub fn regression_timeline_message_with<'s, P, C, V: PlanVariantTiming, W>(
    workload: &'s Workload<P, C, V, W>,
    started_at: Option<&str>,
    query: &str,
    queries: impl Iterator<Item = &'s QueryStat<P, C, V, W>>,
    time_noun: culprit_model::i18n::Message,
) -> Option<culprit_model::i18n::Message> {
    let selected = workload.query(query)?;
    let regression =
        regression_cases(workload, started_at, queries).into_iter().find(|r| std::ptr::eq(r.query, selected))?;
    Some(step_sentence_message(time_noun, &regression, true))
}

/// A plan that first ran around the start of the slow period and is slower than an earlier one.
fn plan_change<'a, P, C, V: PlanVariantTiming, W>(
    timeline: &Timeline,
    q: &'a QueryStat<P, C, V, W>,
    s: &Shift,
) -> Option<PlanChange<'a, V>> {
    if q.workload_plans().len() < 2 {
        return None;
    }
    let (start, end) = timeline.bounds(s.start);
    let (start, end) = (parse_epoch_seconds(start)?, parse_epoch_seconds(end)?);
    let previous = s.start.checked_sub(1).and_then(|i| parse_epoch_seconds(timeline.bounds(i).0)).unwrap_or(start);
    let new = q
        .plans
        .iter()
        .filter(|p| p.executions() >= 1.0)
        .filter(|p| p.first_seen().and_then(parse_epoch_seconds).is_some_and(|t| t >= previous && t <= end))
        .max_by(|a, b| a.executions().total_cmp(&b.executions()))?;
    let old = q
        .plans
        .iter()
        .filter(|p| p.id() != new.id() && p.executions() >= 5.0)
        .filter(|p| p.first_seen().and_then(parse_epoch_seconds).is_none_or(|t| t < start))
        .min_by(|a, b| a.mean_time_ms().total_cmp(&b.mean_time_ms()))?;
    (new.mean_time_ms() >= old.mean_time_ms() * SLOW_BUCKET).then_some(PlanChange { new, old })
}

/// "3.4×": how many times slower, as people say it (whole from 10×, and "2×" rather than "2.0×").
fn times(factor: f64) -> String {
    let n = if factor >= 10.0 { format!("{}", factor.round()) } else { format!("{factor:.1}") };
    let n = n.strip_suffix(".0").map(str::to_string).unwrap_or(n);
    t!("common.factor", n = format::digits(n))
}

fn hours_phrase_message(hours: f64) -> culprit_model::i18n::Message {
    if hours >= 1.5 {
        culprit_model::message!("check.regression.span.hours", n = hours.round())
    } else {
        culprit_model::message!("check.regression.span.minutes", n = (hours * 60.0).round().max(1.0))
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
    use super::{QueryTrend, hours_phrase_message, measured_time, shift, short_when, times, when_phrase};

    fn trend(means: &[f64], runs: f64) -> QueryTrend {
        QueryTrend {
            time_ms: means.iter().map(|m| Some(m * runs)).collect(),
            executions: means.iter().map(|_| Some(runs)).collect(),
            ..Default::default()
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

    /// Two measured buckets on each side, with 20 runs before the step and 10 after it.
    #[test]
    fn a_step_needs_enough_runs_on_both_sides() {
        let found = |buckets: &[Option<(f64, f64)>]| {
            let trend = QueryTrend {
                time_ms: buckets.iter().map(|bucket| bucket.map(|(runs, average)| runs * average)).collect(),
                executions: buckets.iter().map(|bucket| bucket.map(|(runs, _)| runs)).collect(),
                ..Default::default()
            };
            shift(&trend, buckets.len()).map(|shift| shift.start)
        };
        let (fast, slow) = (|runs| Some((runs, 10.0)), |runs| Some((runs, 60.0)));
        assert_eq!(found(&[fast(10.0), fast(10.0), slow(5.0), slow(5.0)]), Some(2));
        assert_eq!(found(&[fast(10.0), fast(9.0), slow(5.0), slow(5.0)]), None);
        assert_eq!(found(&[fast(10.0), fast(10.0), slow(5.0), slow(4.0)]), None);
        assert_eq!(found(&[None, fast(100.0), slow(100.0), slow(100.0)]), None);
        assert_eq!(found(&[fast(100.0), fast(100.0), slow(100.0), None]), None);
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
        assert_eq!(hours_phrase_message(1.4).render(), "84 minutes");
        assert_eq!(hours_phrase_message(1.5).render(), "2 hours");
    }
}
